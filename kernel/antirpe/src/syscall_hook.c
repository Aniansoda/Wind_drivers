// SPDX-License-Identifier: GPL-2.0-only
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/rcupdate.h>

#include "antirpe.h"
#include "antirpe_symbols.h"
#include "antirpe_patch.h"
#include "antirpe_syscall.h"

#define ANTIRPE_MAX_SYSCALL_HOOKS 24

static DEFINE_MUTEX(sct_lock);
static struct antirpe_syscall_slot hooked_slots[ANTIRPE_MAX_SYSCALL_HOOKS];
static int hooked_count;
static antirpe_syscall_fn_t *sct_base;

int antirpe_syscall_init(void)
{
	if (!g_ar_syms.sys_call_table)
		return -ENOENT;
	sct_base = (antirpe_syscall_fn_t *)g_ar_syms.sys_call_table;
	memset(hooked_slots, 0, sizeof(hooked_slots));
	hooked_count = 0;
	return 0;
}

antirpe_syscall_fn_t antirpe_syscall_get_orig(int nr)
{
	int i;
	antirpe_syscall_fn_t fn = NULL;

	if (nr < 0 || nr >= __NR_syscalls)
		return NULL;

	for (i = 0; i < READ_ONCE(hooked_count); i++) {
		if (hooked_slots[i].active && hooked_slots[i].nr == nr) {
			fn = (antirpe_syscall_fn_t)READ_ONCE(hooked_slots[i].orig_addr);
			break;
		}
	}
	return fn;
}

int antirpe_syscall_hook(int nr, antirpe_syscall_fn_t fn, antirpe_syscall_fn_t *orig_out)
{
	unsigned long orig;
	int i, ret;

	if (!sct_base || !fn || nr < 0 || nr >= __NR_syscalls)
		return -EINVAL;

	mutex_lock(&sct_lock);

	for (i = 0; i < hooked_count; i++) {
		if (hooked_slots[i].active && hooked_slots[i].nr == nr) {
			if (orig_out)
				*orig_out = (antirpe_syscall_fn_t)hooked_slots[i].orig_addr;
			mutex_unlock(&sct_lock);
			return -EALREADY;
		}
	}

	if (hooked_count >= ANTIRPE_MAX_SYSCALL_HOOKS) {
		mutex_unlock(&sct_lock);
		return -ENOSPC;
	}

	orig = (unsigned long)READ_ONCE(sct_base[nr]);
	if (orig_out)
		*orig_out = (antirpe_syscall_fn_t)orig;

	/* Publish original pointer BEFORE patching the table so handlers never see NULL. */
	hooked_slots[hooked_count].nr = nr;
	hooked_slots[hooked_count].slot_addr = (unsigned long)&sct_base[nr];
	hooked_slots[hooked_count].orig_addr = orig;
	hooked_slots[hooked_count].hook_addr = (unsigned long)fn;
	WRITE_ONCE(hooked_slots[hooked_count].active, true);
	smp_wmb();

	ret = antirpe_patch_rodata(&sct_base[nr], &fn, sizeof(fn),
				   ANTIRPE_PATCH_FLUSH_DCACHE);
	if (ret) {
		WRITE_ONCE(hooked_slots[hooked_count].active, false);
		ar_err("syscall hook %d failed: %d\n", nr, ret);
		mutex_unlock(&sct_lock);
		return ret;
	}

	WRITE_ONCE(hooked_count, hooked_count + 1);
	ar_dbg("syscall hooked nr=%d orig=%lx -> %lx\n",
	       nr, orig, (unsigned long)fn);
	mutex_unlock(&sct_lock);
	return 0;
}

void antirpe_syscall_unhook(int nr)
{
	int i;

	if (!sct_base || nr < 0 || nr >= __NR_syscalls)
		return;

	mutex_lock(&sct_lock);
	for (i = 0; i < hooked_count; i++) {
		if (!hooked_slots[i].active || hooked_slots[i].nr != nr)
			continue;

		antirpe_patch_rodata(&sct_base[nr],
				     &hooked_slots[i].orig_addr,
				     sizeof(antirpe_syscall_fn_t),
				     ANTIRPE_PATCH_FLUSH_DCACHE);
		WRITE_ONCE(hooked_slots[i].active, false);
		break;
	}
	mutex_unlock(&sct_lock);
}

void antirpe_syscall_exit(void)
{
	int i;

	if (!sct_base)
		return;

	mutex_lock(&sct_lock);
	for (i = hooked_count - 1; i >= 0; i--) {
		if (!hooked_slots[i].active)
			continue;
		antirpe_patch_rodata(&sct_base[hooked_slots[i].nr],
				     &hooked_slots[i].orig_addr,
				     sizeof(antirpe_syscall_fn_t),
				     ANTIRPE_PATCH_FLUSH_DCACHE);
		WRITE_ONCE(hooked_slots[i].active, false);
	}
	hooked_count = 0;
	mutex_unlock(&sct_lock);

	/* Ensure all CPUs have left wrapper code before module memory is freed. */
	synchronize_rcu();
}

static void scrub_slot_overlap(unsigned long read_start, size_t len, void *buf,
			       unsigned long slot_start, unsigned long orig_val)
{
	unsigned long read_end;
	unsigned long slot_end = slot_start + sizeof(unsigned long);
	unsigned long ov_start, ov_end;
	size_t dst_off, src_off, ov_len;
	const u8 *src_bytes = (const u8 *)&orig_val;
	u8 *dst_bytes = (u8 *)buf;

	if (!len)
		return;
	read_end = read_start + len;
	if (read_end < read_start)
		read_end = ULONG_MAX;

	if (read_start >= slot_end || read_end <= slot_start)
		return;

	ov_start = max(read_start, slot_start);
	ov_end = min(read_end, slot_end);
	dst_off = (size_t)(ov_start - read_start);
	src_off = (size_t)(ov_start - slot_start);
	ov_len = (size_t)(ov_end - ov_start);

	memcpy(dst_bytes + dst_off, src_bytes + src_off, ov_len);
}

void antirpe_syscall_scrub_kread(unsigned long vaddr, void *buf, size_t len)
{
	int i, cnt;

	if (!buf || !len)
		return;

	cnt = READ_ONCE(hooked_count);
	for (i = 0; i < cnt; i++) {
		if (!READ_ONCE(hooked_slots[i].active))
			continue;
		scrub_slot_overlap(vaddr, len, buf,
				   hooked_slots[i].slot_addr,
				   hooked_slots[i].orig_addr);
	}
}

void antirpe_syscall_scrub_physread(phys_addr_t paddr, void *buf, size_t len)
{
	int i, cnt;

	if (!buf || !len)
		return;

	cnt = READ_ONCE(hooked_count);
	for (i = 0; i < cnt; i++) {
		int err = 0;
		unsigned long sp;

		if (!READ_ONCE(hooked_slots[i].active))
			continue;
		sp = antirpe_virt_to_phys(hooked_slots[i].slot_addr, &err);
		if (err)
			continue;
		scrub_slot_overlap((unsigned long)paddr, len, buf,
				   sp, hooked_slots[i].orig_addr);
	}
}
