// SPDX-License-Identifier: GPL-2.0-only
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/bsearch.h>
#include <linux/string.h>
#include <linux/sched/signal.h>
#include <linux/version.h>
#include <linux/mm.h>

#include "antirpe.h"
#include "antirpe_symbols.h"

struct antirpe_core_syms g_ar_syms;

typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);
typedef const char *(*kallsyms_lookup_t)(unsigned long addr,
					 unsigned long *symbolsize,
					 unsigned long *offset,
					 char **modname, char *namebuf);
typedef int (*kallsyms_on_each_match_t)(int (*fn)(void *, unsigned long),
					const char *name, void *data);
#if ANTIRPE_KALLSYMS_CB_NO_MOD
typedef int (*kallsyms_on_each_t)(int (*fn)(void *, const char *, unsigned long),
				  void *data);
#else
typedef int (*kallsyms_on_each_t)(int (*fn)(void *, const char *,
					    struct module *, unsigned long),
				  void *data);
#endif

static kallsyms_lookup_name_t kln_fn;
static kallsyms_lookup_t klookup_fn;
#if ANTIRPE_HAVE_MATCH_SYMBOL
static kallsyms_on_each_match_t koem_fn;
#endif
static kallsyms_on_each_t koe_fn;

/*
 * One-shot kprobe bootstrap to locate kallsyms_lookup_name without depending
 * on EXPORT_SYMBOL. The kprobe is unregistered immediately before init exits,
 * leaving zero persistent kprobes and pristine kernel .text.
 */
static unsigned long bootstrap_kallsyms_lookup_name(void)
{
#ifdef CONFIG_KPROBES
	struct kprobe kp;
	unsigned long addr = 0;
	int ret;

	memset(&kp, 0, sizeof(kp));
	kp.symbol_name = "kallsyms_lookup_name";
	ret = register_kprobe(&kp);
	if (ret < 0) {
		ar_err("kprobe bootstrap failed: %d\n", ret);
		return 0;
	}
	addr = (unsigned long)kp.addr;
	unregister_kprobe(&kp);
	return addr;
#else
	return 0;
#endif
}

unsigned long __nocfi antirpe_lookup_symbol(const char *name)
{
	if (!name || !name[0] || !kln_fn)
		return 0;
	return kln_fn(name);
}

#if ANTIRPE_HAVE_MATCH_SYMBOL
static int first_match_cb(void *data, unsigned long addr)
{
	*(unsigned long *)data = addr;
	return 1;
}
#endif

unsigned long __nocfi antirpe_lookup_kernel_symbol(const char *name)
{
	unsigned long addr = 0;
	char *modname = NULL;
	char buf[KSYM_SYMBOL_LEN];

	if (!name || !name[0])
		return 0;

#if ANTIRPE_HAVE_MATCH_SYMBOL
	if (likely(koem_fn)) {
		koem_fn(first_match_cb, name, &addr);
		if (addr)
			return addr;
	}
#endif

	addr = antirpe_lookup_symbol(name);
	if (!addr)
		return 0;

	/* Reject module-owned symbols when looking strictly for vmlinux symbols. */
	if (klookup_fn) {
		klookup_fn(addr, NULL, NULL, &modname, buf);
		if (unlikely(modname))
			return 0;
	} else if (g_ar_syms.stext && g_ar_syms.etext) {
		if (addr < g_ar_syms.stext || addr >= g_ar_syms.etext) {
			/* Allow .rodata/.data core symbols (e.g. sys_call_table). */
			if (!(g_ar_syms.rodata_start && g_ar_syms.rodata_end &&
			      addr >= g_ar_syms.rodata_start && addr < g_ar_syms.rodata_end))
				return 0;
		}
	}

	return addr;
}

struct variant_ctx {
	const char *target;
	size_t target_len;
	void *match;
};

static inline bool has_suffix(const char *name, size_t nlen,
			      const char *sfx, size_t slen)
{
	return nlen >= slen && strcmp(name + nlen - slen, sfx) == 0;
}

static int variant_match_common(struct variant_ctx *ctx, const char *name,
				unsigned long addr)
{
	size_t nlen;

	if (!name || !addr)
		return 0;

	nlen = strlen(name);
	if (strcmp(name, ctx->target) != 0) {
		if (nlen <= ctx->target_len ||
		    strncmp(name, ctx->target, ctx->target_len) != 0 ||
		    (name[ctx->target_len] != '.' && name[ctx->target_len] != '$'))
			return 0;
	}

#if !ANTIRPE_USE_KCFI
	if (has_suffix(name, nlen, ".cfi_jt", 7)) {
		ctx->match = (void *)addr;
		return 1;
	}
#endif

	if (!ctx->match) {
		ctx->match = (void *)addr;
#if ANTIRPE_USE_KCFI
		return 1;
#endif
	}
	return 0;
}

#if ANTIRPE_KALLSYMS_CB_NO_MOD
static int variant_cb(void *data, const char *name, unsigned long addr)
{
	return variant_match_common(data, name, addr);
}
#else
static int variant_cb(void *data, const char *name, struct module *mod,
		      unsigned long addr)
{
	if (mod)
		return 1;
	return variant_match_common(data, name, addr);
}
#endif

void * __nocfi antirpe_resolve_func_symbol(const char *name)
{
	unsigned long addr;
	struct variant_ctx ctx;

	if (!name || !name[0])
		return NULL;

#if !ANTIRPE_USE_KCFI
	{
		char cfi_name[KSYM_NAME_LEN];

		snprintf(cfi_name, sizeof(cfi_name), "%s.cfi_jt", name);
		addr = antirpe_lookup_kernel_symbol(cfi_name);
		if (addr)
			return (void *)addr;
	}
#endif

	addr = antirpe_lookup_kernel_symbol(name);
	if (addr)
		return (void *)addr;

	if (!koe_fn)
		return NULL;

	memset(&ctx, 0, sizeof(ctx));
	ctx.target = name;
	ctx.target_len = strlen(name);
	koe_fn(variant_cb, &ctx);
	return ctx.match;
}

struct batch_entry {
	const char *name;
	unsigned long addr;
	u32 idx;
};

struct batch_ctx {
	struct batch_entry *entries;
	u32 count;
	u32 remaining;
	char key[KSYM_NAME_LEN];
};

static int batch_entry_cmp(const void *a, const void *b)
{
	return strcmp(((const struct batch_entry *)a)->name,
		      ((const struct batch_entry *)b)->name);
}

static int batch_key_cmp(const void *key, const void *elt)
{
	return strcmp((const char *)key, ((const struct batch_entry *)elt)->name);
}

static int batch_match_common(struct batch_ctx *ctx, const char *name,
			      unsigned long addr)
{
	struct batch_entry *e, *end = ctx->entries + ctx->count;
	const char *cut, *key = name;
	size_t len;

	if (fatal_signal_pending(current))
		return -EINTR;
	if (!name || !addr)
		return 0;

	cut = strchr(name, '$');
	if (!cut)
		cut = strstr(name, ".llvm.");
	if (cut) {
		len = (size_t)(cut - name);
		if (!len || len >= sizeof(ctx->key))
			return 0;
		memcpy(ctx->key, name, len);
		ctx->key[len] = '\0';
		key = ctx->key;
	}

	e = bsearch(key, ctx->entries, ctx->count, sizeof(*e), batch_key_cmp);
	if (!e)
		return 0;

	while (e > ctx->entries && !strcmp(e[-1].name, key))
		e--;
	for (; e < end && !strcmp(e->name, key); e++) {
		if (!e->addr) {
			e->addr = addr;
			ctx->remaining--;
		}
	}
	return ctx->remaining ? 0 : 1;
}

#if ANTIRPE_KALLSYMS_CB_NO_MOD
static int batch_cb(void *data, const char *name, unsigned long addr)
{
	return batch_match_common(data, name, addr);
}
#else
static int batch_cb(void *data, const char *name, struct module *mod,
		    unsigned long addr)
{
	if (mod)
		return 1;
	return batch_match_common(data, name, addr);
}
#endif

int __nocfi antirpe_lookup_symbols_batch(const char *const *names,
					 unsigned long *addrs, u32 count)
{
	struct batch_ctx *ctx;
	u32 i, n = 0;
	int ret = 0;

	if (!count)
		return 0;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;
	ctx->entries = kvmalloc_array(count, sizeof(*ctx->entries), GFP_KERNEL);
	if (!ctx->entries) {
		kfree(ctx);
		return -ENOMEM;
	}

	for (i = 0; i < count; i++) {
		addrs[i] = 0;
		if (!names[i])
			continue;
		ctx->entries[n].name = names[i];
		ctx->entries[n].addr = 0;
		ctx->entries[n].idx = i;
		n++;
	}
	ctx->count = n;
	ctx->remaining = n;

	if (n > 1)
		sort(ctx->entries, n, sizeof(*ctx->entries), batch_entry_cmp, NULL);

#if ANTIRPE_HAVE_MATCH_SYMBOL
	if (koem_fn) {
		for (i = 0; i < n && ctx->remaining; i++) {
			struct batch_entry *e = &ctx->entries[i];

			if (e->addr)
				continue;
			koem_fn(first_match_cb, e->name, &e->addr);
			if (!e->addr)
				continue;
			ctx->remaining--;
			while (i + 1 < n && !strcmp(ctx->entries[i + 1].name, e->name)) {
				ctx->entries[++i].addr = e->addr;
				ctx->remaining--;
			}
			if (fatal_signal_pending(current)) {
				ret = -EINTR;
				break;
			}
		}
	}
#endif

	if (ret >= 0 && ctx->remaining) {
		if (koe_fn) {
			ret = koe_fn(batch_cb, ctx);
		} else {
			for (i = 0; i < n; i++) {
				if (ctx->entries[i].addr)
					continue;
				ctx->entries[i].addr =
					antirpe_lookup_kernel_symbol(ctx->entries[i].name);
				if (fatal_signal_pending(current)) {
					ret = -EINTR;
					break;
				}
				cond_resched();
			}
		}
	}

	if (ret >= 0) {
		ret = 0;
		for (i = 0; i < n; i++) {
			addrs[ctx->entries[i].idx] = ctx->entries[i].addr;
			if (ctx->entries[i].addr)
				ret++;
		}
	}

	kvfree(ctx->entries);
	kfree(ctx);
	return ret;
}

int __init antirpe_symbols_init(void)
{
	static const char *const sym_names[] = {
		"sys_call_table",
		"init_mm",
		"_stext",
		"_etext",
		"__start_rodata",
		"__end_rodata",
		"kallsyms_on_each_symbol",
		"kallsyms_on_each_match_symbol",
		"do_sys_openat2",
		"do_mount",
		"kern_path",
	};
	unsigned long addrs[ARRAY_SIZE(sym_names)] = { 0 };
	int resolved;

	kln_fn = (kallsyms_lookup_name_t)bootstrap_kallsyms_lookup_name();
	if (!kln_fn) {
		ar_err("cannot resolve kallsyms_lookup_name\n");
		return -ENOENT;
	}

	/* Bootstrap walkers and lookup helper first (no EXPORT_SYMBOL reliance). */
	klookup_fn = (kallsyms_lookup_t)antirpe_lookup_symbol("kallsyms_lookup");
	koe_fn = (kallsyms_on_each_t)antirpe_lookup_symbol("kallsyms_on_each_symbol");
#if ANTIRPE_HAVE_MATCH_SYMBOL
	koem_fn = (kallsyms_on_each_match_t)antirpe_lookup_symbol("kallsyms_on_each_match_symbol");
#endif

	resolved = antirpe_lookup_symbols_batch(sym_names, addrs, ARRAY_SIZE(sym_names));
	if (resolved < 0)
		return resolved;

	g_ar_syms.sys_call_table = addrs[0];
	g_ar_syms.init_mm = addrs[1];
	g_ar_syms.stext = addrs[2];
	g_ar_syms.etext = addrs[3];
	g_ar_syms.rodata_start = addrs[4];
	g_ar_syms.rodata_end = addrs[5];
	g_ar_syms.kallsyms_on_each_symbol = addrs[6];
	g_ar_syms.kallsyms_on_each_match_symbol = addrs[7];
	g_ar_syms.do_sys_openat2 = addrs[8];
	g_ar_syms.do_mount = addrs[9];
	g_ar_syms.kern_path = addrs[10];

	if (!g_ar_syms.sys_call_table || !g_ar_syms.init_mm) {
		ar_err("missing required symbols: sct=%lx init_mm=%lx\n",
		       g_ar_syms.sys_call_table, g_ar_syms.init_mm);
		return -ENOENT;
	}

	ar_dbg("symbols resolved: sct=%lx init_mm=%lx stext=%lx..%lx\n",
	       g_ar_syms.sys_call_table, g_ar_syms.init_mm,
	       g_ar_syms.stext, g_ar_syms.etext);
	return 0;
}
