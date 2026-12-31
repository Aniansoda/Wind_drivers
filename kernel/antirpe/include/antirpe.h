/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ANTIRPE_H
#define _ANTIRPE_H

#include <linux/types.h>
#include <linux/atomic.h>
#include <linux/sched.h>
#include <linux/uidgid.h>
#include "antirpe_compat.h"

#define ANTIRPE_VERSION_STR "1.0.0"

/* Maximum number of user-supplied filter entries per list. */
#define ANTIRPE_MAX_LIST_ITEMS 16
#define ANTIRPE_MAX_ITEM_LEN   64
#define ANTIRPE_MAX_PHYS_RANGES 8

/* Mountdata mitigation modes. */
enum antirpe_mountdata_mode {
	ANTIRPE_MOUNT_AUDIT = 0,          /* Log only (when ANTIRPE_DEBUG) */
	ANTIRPE_MOUNT_EBUSY = 1,          /* Return -EBUSY (matches exclusive bdev conflict) */
	ANTIRPE_MOUNT_SANITIZED_BIND = 2, /* Rebind existing sanitized mountpoint as RO (default) */
};

struct antirpe_phys_range {
	phys_addr_t start;
	phys_addr_t end;
};

struct antirpe_config {
	/* Global feature toggles */
	bool enable_drm_guard;
	bool enable_mem_guard;
	bool enable_lpe_guard;
	bool enable_mount_guard;
	bool enable_supercall_guard;
	bool enable_sc_guard;

	/*
	 * Stealth level:
	 *   0 = visible to trusted root (still hidden from untrusted callers)
	 *   1 = KernelSU-parity kobject_del(/sys/module/<name>) + args wipe
	 *   2 = deep stealth (level 1 + stop_machine list_del_init, disables rmmod)
	 */
	int stealth;

	/* Optional honeypot: create benign /proc/pmicwd only if requested explicitly. */
	bool pmicwd_honeypot;

	/* Optional bootloader state spoofing in /proc/cmdline & /proc/bootconfig. */
	bool spoof_bootstate;

	/* Mountdata defense strategy. */
	int mountdata_mode;

	/* Enforce defense on all non-system callers (uid >= 10000) or also root probes. */
	bool protect_from_root_probes;

	/* UID below which callers are treated as core OS when comm matches graphics/init. */
	u32 min_app_uid;

	/* Optional comma-separated lists supplied via module_param. */
	char target_comms_raw[256];
	char allow_comms_raw[256];
	char protected_mods_raw[256];
	char protected_keywords_raw[256];
	char protected_phys_raw[256];

	/* Parsed arrays (initialized once before hooks go live). */
	char target_comms[ANTIRPE_MAX_LIST_ITEMS][ANTIRPE_MAX_ITEM_LEN];
	int target_comm_count;

	char allow_comms[ANTIRPE_MAX_LIST_ITEMS][ANTIRPE_MAX_ITEM_LEN];
	int allow_comm_count;

	char protected_mods[ANTIRPE_MAX_LIST_ITEMS][ANTIRPE_MAX_ITEM_LEN];
	int protected_mod_count;

	char protected_keywords[ANTIRPE_MAX_LIST_ITEMS][ANTIRPE_MAX_ITEM_LEN];
	int protected_keyword_count;

	struct antirpe_phys_range phys_ranges[ANTIRPE_MAX_PHYS_RANGES];
	int phys_range_count;
};

struct antirpe_stats {
	atomic64_t drm_fd_shadowed;
	atomic64_t drm_mmap_decoyed;
	atomic64_t mem_writes_absorbed;
	atomic64_t mem_reads_shadowed;
	atomic64_t pmicwd_trapped;
	atomic64_t phys_kcore_scrubbed;
	atomic64_t modload_blocked;
	atomic64_t mountdata_neutralized;
	atomic64_t supercall_cloaked;
	atomic64_t sc_filters_applied;
};

extern struct antirpe_config g_ar_cfg;
extern struct antirpe_stats g_ar_stats;

/* Policy helpers (policy.c) */
int antirpe_policy_init(void);
void antirpe_policy_exit(void);

bool antirpe_is_protected_gfx_task(struct task_struct *tsk);
bool antirpe_is_trusted_system_caller(struct task_struct *tsk);
bool antirpe_is_trusted_gfx_peer(struct task_struct *tsk);
bool antirpe_is_trusted_mount_caller(struct task_struct *tsk);
bool antirpe_is_trusted_supercall_caller(struct task_struct *tsk);
bool antirpe_is_untrusted_probe_caller(struct task_struct *tsk);
bool antirpe_should_hide_modname(const char *line, size_t len);
bool antirpe_should_scrub_kmsg_line(const char *line, size_t len);
bool antirpe_is_protected_phys_range(phys_addr_t paddr, size_t len,
				   phys_addr_t *ov_start, phys_addr_t *ov_end);
bool antirpe_is_suspicious_comm(const char *comm);
bool antirpe_uid_in_app_range(kuid_t kuid);
bool antirpe_ci_contains(const char *hay, size_t hay_len, const char *needle);

/* Shared decoy framebuffer generator (policy.c) */
void antirpe_fill_decoy_frame(void *buf, size_t size, u32 width, u32 height,
			      u32 pitch, u32 bpp, u64 frame_seq);

/* Subsystem lifecycle */
int antirpe_symbols_init(void);
int antirpe_syscall_init(void);
void antirpe_syscall_exit(void);
int antirpe_fops_init(void);
void antirpe_fops_exit(void);
int antirpe_sc_init(void);
void antirpe_sc_exit(void);
int antirpe_drm_init(void);
void antirpe_drm_exit(void);
int antirpe_memguard_init(void);
void antirpe_memguard_exit(void);
int antirpe_lpe_init(void);
void antirpe_lpe_exit(void);
int antirpe_mount_init(void);
void antirpe_mount_exit(void);
int antirpe_supercall_init(void);
void antirpe_supercall_exit(void);
int antirpe_stealth_init(void);
void antirpe_stealth_exit(void);

#endif /* _ANTIRPE_H */
