// SPDX-License-Identifier: GPL-2.0-only
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/errno.h>
#include <linux/version.h>

#include "antirpe.h"
#include "antirpe_sc.h"
#include "antirpe_patch.h"
#include "antirpe_syscall.h"
#include "antirpe_mountguard.h"

/* SYSLOG actions (from kernel/printk/printk.c). */
#define AR_SYSLOG_ACTION_READ          2
#define AR_SYSLOG_ACTION_READ_ALL      3
#define AR_SYSLOG_ACTION_READ_CLEAR    4

static antirpe_syscall_fn_t orig_syslog;

/*
 * Constant-work masked byte replacement: walks every byte of `dst` without
 * data-dependent branches so cache/latency profiles stay uniform between
 * protected and unprotected reads.
 */
void antirpe_masked_replace(void *dst, const void *repl, size_t len, bool do_replace)
{
	u8 *d = (u8 *)dst;
	const u8 *r = (const u8 *)repl;
	u8 mask = do_replace ? 0xFF : 0x00;
	size_t i;

	if (!dst || !repl || !len)
		return;

	for (i = 0; i < len; i++)
		d[i] = (u8)((d[i] & ~mask) | (r[i] & mask));
}

void antirpe_masked_zero(void *dst, size_t len, bool do_zero)
{
	u8 *d = (u8 *)dst;
	u8 keep_mask = do_zero ? 0x00 : 0xFF;
	size_t i;

	if (!dst || !len)
		return;

	for (i = 0; i < len; i++)
		d[i] &= keep_mask;
}

void antirpe_sc_scrub_kaddr(unsigned long vaddr, void *buf, size_t len)
{
	unsigned long hit_s = 0, hit_e = 0;
	bool hit;

	if (!buf || !len)
		return;

	/* Restore original pointers for any hooked sys_call_table slots. */
	antirpe_syscall_scrub_kread(vaddr, buf, len);

	/* Redact this module's own loaded memory pages. */
	hit = antirpe_range_overlaps_self(vaddr, len, &hit_s, &hit_e);
	if (hit && hit_e > hit_s) {
		size_t off = (size_t)(hit_s - vaddr);
		size_t ov_len = (size_t)(hit_e - hit_s);

		antirpe_masked_zero((u8 *)buf + off, ov_len, true);
		atomic64_inc(&g_ar_stats.phys_kcore_scrubbed);
	} else {
		/* Touch buffer uniformly to flatten read-latency deltas. */
		antirpe_masked_zero(buf, min_t(size_t, len, 64), false);
	}
}

void antirpe_sc_scrub_paddr(phys_addr_t paddr, void *buf, size_t len)
{
	phys_addr_t ov_s = 0, ov_e = 0;
	unsigned long page_cur, page_end;
	bool scrubbed = false;

	if (!buf || !len)
		return;

	/* Restore pristine sys_call_table entries at their physical backing. */
	antirpe_syscall_scrub_physread(paddr, buf, len);

	/* Scrub configured protected physical page ranges. */
	if (antirpe_is_protected_phys_range(paddr, len, &ov_s, &ov_e)) {
		size_t off = (size_t)(ov_s - paddr);
		size_t ov_len = (size_t)(ov_e - ov_s);

		antirpe_masked_zero((u8 *)buf + off, ov_len, true);
		scrubbed = true;
	}

	/* Scrub this module's own text/data/rodata physical backing pages. */
	page_cur = (unsigned long)paddr & PAGE_MASK;
	page_end = ((unsigned long)paddr + len + PAGE_SIZE - 1) & PAGE_MASK;
	if (page_end > page_cur) {
		struct module *m = THIS_MODULE;
#if ANTIRPE_HAVE_MOD_MEM
		int t;
		for (t = 0; m && t < MOD_MEM_NUM_TYPES; t++) {
			unsigned long base = (unsigned long)m->mem[t].base;
			unsigned long sz = m->mem[t].size;
			unsigned long va;

			for (va = base & PAGE_MASK; sz && va < base + sz; va += PAGE_SIZE) {
				int err = 0;
				unsigned long mp = antirpe_virt_to_phys(va, &err);

				if (err)
					continue;
				mp &= PAGE_MASK;
				if (mp >= page_cur && mp < page_end) {
					unsigned long rs = max((unsigned long)paddr, mp);
					unsigned long re = min((unsigned long)paddr + len, mp + PAGE_SIZE);
					if (re > rs) {
						antirpe_masked_zero((u8 *)buf + (rs - (unsigned long)paddr),
								    (size_t)(re - rs), true);
						scrubbed = true;
					}
				}
			}
		}
#else
		unsigned long base = m ? (unsigned long)m->core_layout.base : 0;
		unsigned long sz = m ? m->core_layout.size : 0;
		unsigned long va;

		for (va = base & PAGE_MASK; sz && va < base + sz; va += PAGE_SIZE) {
			int err = 0;
			unsigned long mp = antirpe_virt_to_phys(va, &err);

			if (err)
				continue;
			mp &= PAGE_MASK;
			if (mp >= page_cur && mp < page_end) {
				unsigned long rs = max((unsigned long)paddr, mp);
				unsigned long re = min((unsigned long)paddr + len, mp + PAGE_SIZE);
				if (re > rs) {
					antirpe_masked_zero((u8 *)buf + (rs - (unsigned long)paddr),
							    (size_t)(re - rs), true);
					scrubbed = true;
				}
			}
		}
#endif
	}

	if (scrubbed)
		atomic64_inc(&g_ar_stats.phys_kcore_scrubbed);
	else
		antirpe_masked_zero(buf, min_t(size_t, len, 64), false);
}

static int filter_lines_generic(const char *src, size_t src_len,
				char **out, size_t *out_len,
				bool (*drop_line)(const char *line, size_t len))
{
	char *dst;
	size_t pos = 0, wpos = 0;

	dst = vzalloc(src_len + 1);
	if (!dst)
		return -ENOMEM;

	while (pos < src_len) {
		const char *nl = memchr(src + pos, '\n', src_len - pos);
		size_t line_len = nl ? (size_t)(nl - (src + pos)) + 1 : (src_len - pos);

		if (!drop_line(src + pos, line_len)) {
			memcpy(dst + wpos, src + pos, line_len);
			wpos += line_len;
		} else {
			atomic64_inc(&g_ar_stats.sc_filters_applied);
		}
		pos += line_len;
	}

	*out = dst;
	*out_len = wpos;
	return 0;
}

static bool drop_module_line(const char *line, size_t len)
{
	return antirpe_should_hide_modname(line, len);
}

int antirpe_sc_filter_modules(const char *src, size_t src_len,
			      char **out, size_t *out_len)
{
	return filter_lines_generic(src, src_len, out, out_len, drop_module_line);
}

int antirpe_sc_filter_kprobes(const char *src, size_t src_len,
			      char **out, size_t *out_len)
{
	return filter_lines_generic(src, src_len, out, out_len, drop_module_line);
}

/*
 * Filter /proc/kallsyms:
 * - Drop lines belonging to hidden/protected modules.
 * - Zero hex pointer column (consistent with kptr_restrict=2) for untrusted readers.
 */
int antirpe_sc_filter_kallsyms(const char *src, size_t src_len,
			       char **out, size_t *out_len)
{
	char *dst;
	size_t pos = 0, wpos = 0;

	dst = vzalloc(src_len + 1);
	if (!dst)
		return -ENOMEM;

	while (pos < src_len) {
		const char *nl = memchr(src + pos, '\n', src_len - pos);
		size_t line_len = nl ? (size_t)(nl - (src + pos)) + 1 : (src_len - pos);
		const char *line = src + pos;

		if (!antirpe_should_hide_modname(line, line_len)) {
			memcpy(dst + wpos, line, line_len);
			/* Zero 16-hex-digit pointer prefix if present (64-bit arm64). */
			if (line_len >= 18 && dst[wpos + 16] == ' ')
				memset(dst + wpos, '0', 16);
			wpos += line_len;
		} else {
			atomic64_inc(&g_ar_stats.sc_filters_applied);
		}
		pos += line_len;
	}

	*out = dst;
	*out_len = wpos;
	return 0;
}

int antirpe_sc_filter_kmsg_record(const char *src, size_t src_len,
				  char *dst, size_t dst_cap, size_t *out_len)
{
	if (!src || !dst || !out_len || dst_cap == 0)
		return -EINVAL;

	if (antirpe_should_scrub_kmsg_line(src, src_len)) {
		atomic64_inc(&g_ar_stats.sc_filters_applied);
		*out_len = 0;
		return 1; /* record suppressed */
	}

	if (src_len > dst_cap)
		src_len = dst_cap;
	memcpy(dst, src, src_len);
	*out_len = src_len;
	return 0;
}

/* Replace key=value inside cmdline/bootconfig cleanly in-place if present. */
static void replace_kv_token(char *buf, size_t len, const char *key,
			     const char *new_val, size_t max_cap, size_t *cur_len)
{
	size_t klen = strlen(key);
	size_t nvlen = strlen(new_val);
	char *p = buf;
	char *end = buf + *cur_len;

	while (p < end) {
		char *hit = strnstr(p, key, (size_t)(end - p));
		char *vstart, *vend;
		size_t old_vlen;

		if (!hit)
			break;
		vstart = hit + klen;
		vend = vstart;
		while (vend < end && *vend != ' ' && *vend != '\t' &&
		       *vend != '\n' && *vend != '\r' && *vend != '"')
			vend++;
		old_vlen = (size_t)(vend - vstart);

		if (*cur_len + nvlen - old_vlen <= max_cap) {
			memmove(vstart + nvlen, vend, (size_t)(end - vend));
			memcpy(vstart, new_val, nvlen);
			*cur_len = *cur_len + nvlen - old_vlen;
			end = buf + *cur_len;
			p = vstart + nvlen;
			atomic64_inc(&g_ar_stats.sc_filters_applied);
		} else {
			p = vend;
		}
	}
}

int antirpe_sc_filter_cmdline(const char *src, size_t src_len,
			      char **out, size_t *out_len)
{
	size_t cap = src_len + 128;
	char *dst;
	size_t cur = src_len;

	dst = kzalloc(cap, GFP_KERNEL);
	if (!dst)
		return -ENOMEM;
	memcpy(dst, src, src_len);

	replace_kv_token(dst, cap, "androidboot.verifiedbootstate=", "green", cap, &cur);
	replace_kv_token(dst, cap, "androidboot.flash.locked=", "1", cap, &cur);
	replace_kv_token(dst, cap, "androidboot.vbmeta.device_state=", "locked", cap, &cur);

	*out = dst;
	*out_len = cur;
	return 0;
}

int antirpe_sc_filter_bootconfig(const char *src, size_t src_len,
				 char **out, size_t *out_len)
{
	size_t cap = src_len + 128;
	char *dst;
	size_t cur = src_len;

	dst = kzalloc(cap, GFP_KERNEL);
	if (!dst)
		return -ENOMEM;
	memcpy(dst, src, src_len);

	replace_kv_token(dst, cap, "androidboot.verifiedbootstate = \"", "green", cap, &cur);
	replace_kv_token(dst, cap, "androidboot.flash.locked = \"", "1", cap, &cur);
	replace_kv_token(dst, cap, "androidboot.vbmeta.device_state = \"", "locked", cap, &cur);

	*out = dst;
	*out_len = cur;
	return 0;
}

static bool drop_mountinfo_line(const char *line, size_t len)
{
	if (antirpe_ci_contains(line, len, "antirpe") ||
	    antirpe_ci_contains(line, len, "wind") ||
	    antirpe_ci_contains(line, len, "ksu") ||
	    antirpe_ci_contains(line, len, "susfs") ||
	    antirpe_ci_contains(line, len, "magisk"))
		return true;
	return false;
}

int antirpe_sc_filter_mountinfo(const char *src, size_t src_len,
				char **out, size_t *out_len)
{
	char *dst;
	size_t pos = 0, wpos = 0;

	dst = vzalloc(src_len + 1);
	if (!dst)
		return -ENOMEM;

	while (pos < src_len) {
		const char *nl = memchr(src + pos, '\n', src_len - pos);
		size_t line_len = nl ? (size_t)(nl - (src + pos)) + 1 : (src_len - pos);
		const char *line = src + pos;

		if (!drop_mountinfo_line(line, line_len)) {
			memcpy(dst + wpos, line, line_len);
			wpos += line_len;
		} else {
			atomic64_inc(&g_ar_stats.sc_filters_applied);
		}
		pos += line_len;
	}

	*out = dst;
	*out_len = wpos;
	return 0;
}

/* Scrub syslog(2) / klogctl reads (kdmesg) for untrusted callers. */
static asmlinkage long antirpe_sys_syslog(const struct pt_regs *regs)
{
	int type = (int)regs->regs[0];
	char __user *ubuf = (char __user *)regs->regs[1];
	long ret;

	if (unlikely(!orig_syslog))
		return -ENOSYS;

	ret = orig_syslog(regs);
	if (ret <= 0 || !ubuf || !g_ar_cfg.enable_sc_guard)
		return ret;

	if ((type == AR_SYSLOG_ACTION_READ ||
	     type == AR_SYSLOG_ACTION_READ_ALL ||
	     type == AR_SYSLOG_ACTION_READ_CLEAR) &&
	    antirpe_is_untrusted_probe_caller(current)) {
		size_t n = (size_t)ret;
		char *kbuf, *filtered = NULL;
		size_t flen = 0;

		if (n > (16UL * 1024 * 1024))
			return ret;

		kbuf = kvmalloc(n + 1, GFP_KERNEL);
		if (!kbuf)
			return ret;
		if (copy_from_user(kbuf, ubuf, n)) {
			kvfree(kbuf);
			return ret;
		}
		kbuf[n] = '\0';

		if (filter_lines_generic(kbuf, n, &filtered, &flen,
					 antirpe_should_scrub_kmsg_line) == 0) {
			if (flen <= n && copy_to_user(ubuf, filtered, flen) == 0)
				ret = (long)flen;
			kvfree(filtered);
		}
		kvfree(kbuf);
	}
	return ret;
}

int antirpe_sc_hook_syslog(void)
{
	return antirpe_syscall_hook(__NR_syslog, antirpe_sys_syslog, &orig_syslog);
}

void antirpe_sc_unhook_syslog(void)
{
	antirpe_syscall_unhook(__NR_syslog);
}

int antirpe_sc_init(void)
{
	if (!g_ar_cfg.enable_sc_guard)
		return 0;
	return antirpe_sc_hook_syslog();
}

void antirpe_sc_exit(void)
{
	if (g_ar_cfg.enable_sc_guard)
		antirpe_sc_unhook_syslog();
}
