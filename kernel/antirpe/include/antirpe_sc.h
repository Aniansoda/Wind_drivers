/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ANTIRPE_SC_H
#define _ANTIRPE_SC_H

#include <linux/types.h>

/*
 * Anti-side-channel primitives:
 * - Constant-work masked buffer replacement to reduce timing delta between
 *   protected and unprotected regions.
 * - Text/rodata scrubbing for /proc/kcore and /dev/mem read views.
 * - Line-level redaction helpers for /proc/modules, /proc/kallsyms, /dev/kmsg,
 *   kprobes list, cmdline/bootconfig, and mountinfo.
 */

/* Always touches every byte of `dst` whether `do_replace` is 0 or 1. */
void antirpe_masked_replace(void *dst, const void *repl, size_t len, bool do_replace);
void antirpe_masked_zero(void *dst, size_t len, bool do_zero);

/* Scrub a kernel-VA read buffer (self module + patched syscall slots). */
void antirpe_sc_scrub_kaddr(unsigned long vaddr, void *buf, size_t len);

/* Scrub a physical-address read buffer (self module + protected PFNs + syscall table). */
void antirpe_sc_scrub_paddr(phys_addr_t paddr, void *buf, size_t len);

/* Snapshot filters returning freshly kmalloc/vmalloc'd sanitized buffers. */
int antirpe_sc_filter_modules(const char *src, size_t src_len, char **out, size_t *out_len);
int antirpe_sc_filter_kallsyms(const char *src, size_t src_len, char **out, size_t *out_len);
int antirpe_sc_filter_kprobes(const char *src, size_t src_len, char **out, size_t *out_len);
int antirpe_sc_filter_kmsg_record(const char *src, size_t src_len, char *dst, size_t dst_cap, size_t *out_len);
int antirpe_sc_filter_cmdline(const char *src, size_t src_len, char **out, size_t *out_len);
int antirpe_sc_filter_bootconfig(const char *src, size_t src_len, char **out, size_t *out_len);
int antirpe_sc_filter_mountinfo(const char *src, size_t src_len, char **out, size_t *out_len);

/* Hook syslog(2) / klogctl (kdmesg) safely. */
int antirpe_sc_hook_syslog(void);
void antirpe_sc_unhook_syslog(void);

#endif /* _ANTIRPE_SC_H */
