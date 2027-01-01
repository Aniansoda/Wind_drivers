// SPDX-License-Identifier: GPL-2.0-only
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/cred.h>
#include <linux/string.h>
#include <linux/ctype.h>
#include <linux/sched.h>
#include <linux/random.h>

#include "antirpe.h"

struct antirpe_config g_ar_cfg = {
	.enable_drm_guard = true,
	.enable_mem_guard = true,
	.enable_lpe_guard = true,
	.enable_mount_guard = true,
	.enable_supercall_guard = true,
	.enable_sc_guard = true,
#ifdef ANTIRPE_DEBUG
	.stealth = 0,
#else
	.stealth = 1, /* KernelSU parity: hide /sys/module/<name> in release builds */
#endif
	.pmicwd_honeypot = false,
	.spoof_bootstate = true,
	.mountdata_mode = ANTIRPE_MOUNT_SANITIZED_BIND,
	.protect_from_root_probes = true,
	.min_app_uid = 10000,
};

struct antirpe_stats g_ar_stats;

/* Default protected graphics processes on Android (AOSP + Qualcomm + MTK). */
static const char *const default_gfx_comms[] = {
	"surfaceflinger",
	"composer-servic", /* truncated 15-char TASK_COMM_LEN of composer-service */
	"vendor.qti.hard",
	"android.hardwar",
	"hwcomposer",
	"drm_hwc",
};

/* Default trusted system daemons allowed to talk to DRM / mount / gfx. */
static const char *const default_trusted_gfx_comms[] = {
	"surfaceflinger",
	"composer-servic",
	"hwcomposer",
	"drm_hwc",
	"bootanimation",
	"system_server",
	"allocator-servi",
	"vendor.qti.hard",
	"android.hardwar",
	"gpuservice",
};

static const char *const default_trusted_mount_comms[] = {
	"init",
	"vold",
	"ueventd",
	"apexd",
	"zygote",
	"zygote64",
	"installd",
	"recovery",
	"update_engine",
	"sdcard",
	"storaged",
	"fsck",
	"e2fsck",
	"fsck.f2fs",
};

/* Default module names redacted from /proc/modules & /proc/kallsyms for untrusted callers. */
static const char *const default_hidden_mods[] = {
	"antirpe_ace_u",
	"antirpe",
	"wind",
};

/* Default keywords scrubbed from /dev/kmsg & syslog(2) for untrusted callers. */
static const char *const default_kmsg_keywords[] = {
	"antirpe",
	"wind",
	"pmicwd",
	"ktool",
	"msle",
	"glspatch",
	"kernelsu",
	"apatch",
	"susfs",
};

static int parse_csv_list(const char *raw,
			  char out[ANTIRPE_MAX_LIST_ITEMS][ANTIRPE_MAX_ITEM_LEN])
{
	const char *p = raw;
	int count = 0;

	if (!raw || !raw[0])
		return 0;

	while (*p && count < ANTIRPE_MAX_LIST_ITEMS) {
		const char *comma;
		size_t len;

		while (*p == ' ' || *p == '\t' || *p == ',')
			p++;
		if (!*p)
			break;
		comma = strchr(p, ',');
		len = comma ? (size_t)(comma - p) : strlen(p);
		while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t'))
			len--;
		if (len >= ANTIRPE_MAX_ITEM_LEN)
			len = ANTIRPE_MAX_ITEM_LEN - 1;
		if (len > 0) {
			memcpy(out[count], p, len);
			out[count][len] = '\0';
			count++;
		}
		p = comma ? comma + 1 : p + len;
	}
	return count;
}

/* Parse "0xSTART:0xEND,0xSTART2:0xEND2" physical ranges. */
static int parse_phys_ranges(const char *raw, struct antirpe_phys_range *out)
{
	const char *p = raw;
	int count = 0;

	if (!raw || !raw[0])
		return 0;

	while (*p && count < ANTIRPE_MAX_PHYS_RANGES) {
		char item[64];
		const char *comma;
		char *colon;
		size_t len;
		unsigned long long s = 0, e = 0;

		while (*p == ' ' || *p == '\t' || *p == ',')
			p++;
		if (!*p)
			break;
		comma = strchr(p, ',');
		len = comma ? (size_t)(comma - p) : strlen(p);
		if (len >= sizeof(item))
			len = sizeof(item) - 1;
		memcpy(item, p, len);
		item[len] = '\0';

		colon = strchr(item, ':');
		if (colon) {
			*colon = '\0';
			if (kstrtoull(item, 0, &s) == 0 &&
			    kstrtoull(colon + 1, 0, &e) == 0 &&
			    e > s) {
				out[count].start = (phys_addr_t)s;
				out[count].end = (phys_addr_t)e;
				count++;
			}
		}
		p = comma ? comma + 1 : p + len;
	}
	return count;
}

static bool comm_in_list(const char *comm, const char *const *list, size_t count)
{
	size_t i;

	for (i = 0; i < count; i++) {
		if (strncmp(comm, list[i], TASK_COMM_LEN - 1) == 0)
			return true;
	}
	return false;
}

static bool comm_in_cfg_list(const char *comm,
			     const char list[ANTIRPE_MAX_LIST_ITEMS][ANTIRPE_MAX_ITEM_LEN],
			     int count)
{
	int i;

	for (i = 0; i < count; i++) {
		if (list[i][0] && strstr(comm, list[i]))
			return true;
	}
	return false;
}

bool antirpe_ci_contains(const char *hay, size_t hay_len, const char *needle)
{
	size_t nlen = strlen(needle);
	size_t i, j;

	if (!nlen || nlen > hay_len)
		return false;

	for (i = 0; i + nlen <= hay_len; i++) {
		for (j = 0; j < nlen; j++) {
			if (tolower((unsigned char)hay[i + j]) !=
			    tolower((unsigned char)needle[j]))
				break;
		}
		if (j == nlen)
			return true;
	}
	return false;
}

#define ci_contains antirpe_ci_contains

int antirpe_policy_init(void)
{
	g_ar_cfg.target_comm_count =
		parse_csv_list(g_ar_cfg.target_comms_raw, g_ar_cfg.target_comms);
	g_ar_cfg.allow_comm_count =
		parse_csv_list(g_ar_cfg.allow_comms_raw, g_ar_cfg.allow_comms);
	g_ar_cfg.protected_mod_count =
		parse_csv_list(g_ar_cfg.protected_mods_raw, g_ar_cfg.protected_mods);
	g_ar_cfg.protected_keyword_count =
		parse_csv_list(g_ar_cfg.protected_keywords_raw, g_ar_cfg.protected_keywords);
	g_ar_cfg.phys_range_count =
		parse_phys_ranges(g_ar_cfg.protected_phys_raw, g_ar_cfg.phys_ranges);
	return 0;
}

void antirpe_policy_exit(void)
{
}

bool antirpe_uid_in_app_range(kuid_t kuid)
{
	u32 uid = from_kuid_munged(&init_user_ns, kuid);

	return uid >= g_ar_cfg.min_app_uid;
}

bool antirpe_is_protected_gfx_task(struct task_struct *tsk)
{
	char comm[TASK_COMM_LEN];
	u32 uid;

	if (!tsk)
		return false;

	uid = from_kuid_munged(&init_user_ns, task_uid(tsk));
	/* Graphics compositor daemons on Android run as UID 1000 (system) or 0. */
	if (uid != 0 && uid != 1000)
		return false;

	antirpe_get_comm(comm, tsk);
	if (comm_in_list(comm, default_gfx_comms, ARRAY_SIZE(default_gfx_comms)))
		return true;
	if (strstr(comm, "composer") || strstr(comm, "surfaceflin"))
		return true;

	return false;
}

bool antirpe_is_trusted_system_caller(struct task_struct *tsk)
{
	char comm[TASK_COMM_LEN];
	u32 uid;

	if (!tsk)
		return false;

	antirpe_get_comm(comm, tsk);
	if (comm_in_cfg_list(comm, g_ar_cfg.allow_comms, g_ar_cfg.allow_comm_count))
		return true;

	uid = from_kuid_munged(&init_user_ns, task_uid(tsk));
	if (uid == 0 && tsk->pid == 1)
		return true;
	return false;
}

bool antirpe_is_trusted_gfx_peer(struct task_struct *tsk)
{
	char comm[TASK_COMM_LEN];
	u32 uid;

	if (!tsk)
		return false;

	antirpe_get_comm(comm, tsk);
	if (comm_in_cfg_list(comm, g_ar_cfg.allow_comms, g_ar_cfg.allow_comm_count))
		return true;

	uid = from_kuid_munged(&init_user_ns, task_uid(tsk));
	if (uid == 0 || uid == 1000 || uid == 1003 /* AID_GRAPHICS */) {
		if (comm_in_list(comm, default_trusted_gfx_comms,
				 ARRAY_SIZE(default_trusted_gfx_comms)) ||
		    strstr(comm, "composer") || strstr(comm, "surfaceflin") ||
		    strstr(comm, "hwc"))
			return true;
	}
	return false;
}

bool antirpe_is_trusted_mount_caller(struct task_struct *tsk)
{
	char comm[TASK_COMM_LEN];
	u32 uid;

	if (!tsk)
		return false;

	antirpe_get_comm(comm, tsk);
	if (comm_in_cfg_list(comm, g_ar_cfg.allow_comms, g_ar_cfg.allow_comm_count))
		return true;

	/* Explicit target comms are never trusted to remount raw block devices. */
	if (comm_in_cfg_list(comm, g_ar_cfg.target_comms, g_ar_cfg.target_comm_count))
		return false;

	uid = from_kuid_munged(&init_user_ns, task_uid(tsk));
	if (uid != 0 && uid != 1000)
		return false;

	if (tsk->tgid == 1)
		return true;

	return comm_in_list(comm, default_trusted_mount_comms,
			    ARRAY_SIZE(default_trusted_mount_comms));
}

bool antirpe_is_trusted_supercall_caller(struct task_struct *tsk)
{
	char comm[TASK_COMM_LEN];

	if (!tsk)
		return false;

	antirpe_get_comm(comm, tsk);
	if (comm_in_cfg_list(comm, g_ar_cfg.allow_comms, g_ar_cfg.allow_comm_count))
		return true;

	/* By default, cloak SuperCall/prctl magic from all non-allowlisted callers. */
	return false;
}

bool antirpe_is_suspicious_comm(const char *comm)
{
	if (!comm || !comm[0])
		return false;
	if (comm_in_cfg_list(comm, g_ar_cfg.target_comms, g_ar_cfg.target_comm_count))
		return true;
	if (ci_contains(comm, strlen(comm), "kscreencap") ||
	    ci_contains(comm, strlen(comm), "screencapex") ||
	    ci_contains(comm, strlen(comm), "ktool") ||
	    ci_contains(comm, strlen(comm), "mountdata"))
		return true;
	return false;
}

bool antirpe_is_untrusted_probe_caller(struct task_struct *tsk)
{
	char comm[TASK_COMM_LEN];
	u32 uid;

	if (!tsk)
		return false;

	antirpe_get_comm(comm, tsk);
	if (comm_in_cfg_list(comm, g_ar_cfg.allow_comms, g_ar_cfg.allow_comm_count))
		return false;

	if (antirpe_is_suspicious_comm(comm))
		return true;

	uid = from_kuid_munged(&init_user_ns, task_uid(tsk));
	if (uid >= g_ar_cfg.min_app_uid)
		return true;

	/*
	 * Even if an attacker already escalated to UID 0 (e.g. via `sudo` or an
	 * exploit helper), treat non-allowlisted root processes as untrusted
	 * probes when protect_from_root_probes is enabled.
	 */
	if (g_ar_cfg.protect_from_root_probes && uid == 0 && tsk->tgid != 1)
		return true;

	return false;
}

bool antirpe_should_hide_modname(const char *line, size_t len)
{
	size_t i;

	if (!line || !len)
		return false;

	for (i = 0; i < ARRAY_SIZE(default_hidden_mods); i++) {
		size_t mlen = strlen(default_hidden_mods[i]);

		if (len >= mlen && strncmp(line, default_hidden_mods[i], mlen) == 0 &&
		    (len == mlen || line[mlen] == ' ' || line[mlen] == '\t' ||
		     line[mlen] == '\n' || line[mlen] == ']' || line[mlen] == ')'))
			return true;
		if (ci_contains(line, len, default_hidden_mods[i]))
			return true;
	}

	for (i = 0; i < (size_t)g_ar_cfg.protected_mod_count; i++) {
		if (g_ar_cfg.protected_mods[i][0] &&
		    ci_contains(line, len, g_ar_cfg.protected_mods[i]))
			return true;
	}
	return false;
}

bool antirpe_should_scrub_kmsg_line(const char *line, size_t len)
{
	size_t i;

	if (!line || !len)
		return false;

	for (i = 0; i < ARRAY_SIZE(default_kmsg_keywords); i++) {
		if (ci_contains(line, len, default_kmsg_keywords[i]))
			return true;
	}
	for (i = 0; i < (size_t)g_ar_cfg.protected_keyword_count; i++) {
		if (g_ar_cfg.protected_keywords[i][0] &&
		    ci_contains(line, len, g_ar_cfg.protected_keywords[i]))
			return true;
	}
	if (antirpe_should_hide_modname(line, len))
		return true;
	return false;
}

bool antirpe_is_protected_phys_range(phys_addr_t paddr, size_t len,
				     phys_addr_t *ov_start, phys_addr_t *ov_end)
{
	phys_addr_t end;
	int i;

	if (!len)
		return false;
	end = paddr + len;
	if (end < paddr)
		end = ~((phys_addr_t)0);

	for (i = 0; i < g_ar_cfg.phys_range_count; i++) {
		phys_addr_t rs = g_ar_cfg.phys_ranges[i].start;
		phys_addr_t re = g_ar_cfg.phys_ranges[i].end;

		if (paddr < re && end > rs) {
			if (ov_start)
				*ov_start = max(paddr, rs);
			if (ov_end)
				*ov_end = min(end, re);
			return true;
		}
	}
	return false;
}

/*
 * Generate a plausible, non-zero, non-leaking neutral UI gradient frame with
 * subtle per-frame sensor/dither entropy so automated anti-blank checks cannot
 * distinguish the decoy framebuffer from a normal dimmed Android screen.
 */
void antirpe_fill_decoy_frame(void *buf, size_t size, u32 width, u32 height,
			      u32 pitch, u32 bpp, u64 frame_seq)
{
	u8 *p = (u8 *)buf;
	u32 bytes_per_px = max_t(u32, bpp / 8, 4);
	u32 row, col;
	u32 seed;

	if (!buf || !size || !width || !height || !pitch)
		return;

	seed = (u32)(frame_seq * 2654435761U) ^ get_random_u32();

	for (row = 0; row < height; row++) {
		size_t row_off = (size_t)row * pitch;
		u8 base_luma;

		if (row_off >= size)
			break;
		/* Smooth dark slate vertical gradient (RGB 18..42, alpha 255). */
		base_luma = (u8)(18 + (row * 24) / max_t(u32, height, 1));

		for (col = 0; col < width; col++) {
			size_t px_off = row_off + (size_t)col * bytes_per_px;
			u8 dither;

			if (px_off + bytes_per_px > size)
				break;
			seed = seed * 1664525U + 1013904223U;
			dither = (u8)((seed >> 28) & 0x03);

			p[px_off + 0] = base_luma + dither;          /* R/B */
			p[px_off + 1] = base_luma + 2 + dither;      /* G */
			p[px_off + 2] = base_luma + 6 + dither;      /* B/R */
			if (bytes_per_px >= 4)
				p[px_off + 3] = 0xFF;                /* A */
		}
	}
}
