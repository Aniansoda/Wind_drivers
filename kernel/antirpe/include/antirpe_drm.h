/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ANTIRPE_DRM_H
#define _ANTIRPE_DRM_H

#include <linux/fs.h>
#include <linux/types.h>
#include <uapi/drm/drm.h>
#include <uapi/drm/drm_mode.h>

/* Major device number for Linux DRM devices (/dev/dri/card*, /dev/dri/renderD*). */
#define ANTIRPE_DRM_MAJOR 226

/* Sentinel offset high bits marking synthetic decoy dumb buffers in mmap(). */
#define ANTIRPE_DECOY_PGOFF_TAG 0x000000A700000000ULL

struct antirpe_drm_decoy_state {
	struct mutex lock;
	void *fb_buf;           /* vmalloc_user() decoy framebuffer backing */
	size_t fb_size;
	u32 width;
	u32 height;
	u32 pitch;
	u32 bpp;
	u32 depth;
	u32 pixel_format;       /* DRM_FORMAT_* */
	u32 fake_fb_id;
	u32 fake_handle;
	u64 fake_mmap_offset;
	u64 frame_seq;
	pid_t source_tgid;
	int source_fd;
	bool stolen_fd;         /* True if obtained via pidfd_getfd from gfx daemon */
	bool mmap_prepared;
};

/*
 * Check if a file points to a DRM primary/render device (/dev/dri/card*, renderD*).
 */
bool antirpe_is_drm_file(struct file *file);

/*
 * Wrap an existing DRM struct file (either stolen via pidfd_getfd or opened
 * directly by an untrusted caller) with decoy FB/PRIME/MMAP virtualization.
 */
int antirpe_drm_wrap_file(struct file *file, bool stolen, pid_t src_tgid, int src_fd,
			  int local_fd);

/*
 * Create a fresh shadow DRM struct file backed by the real /dev/dri/card*
 * dentry/inode (so /proc/self/fd/N, fstat(), st_rdev, st_ino match authentically)
 * rather than handing out surfaceflinger's live struct file.
 */
int antirpe_drm_install_shadow_fd(struct file *target_file, pid_t target_tgid,
				  int target_fd, unsigned int flags);

#endif /* _ANTIRPE_DRM_H */
