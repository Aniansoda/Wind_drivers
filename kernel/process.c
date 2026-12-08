#include "process.h"
#include "compat.h"
#include "sym.h"
#include <linux/sched.h>
#include <linux/module.h>
#include <linux/tty.h>
#include <linux/mm.h>
#include <generated/uapi/linux/version.h>
/* 4.9 没有 linux/sched/mm.h（4.11 才拆出去），统一用版本宏兜住 */
#include <linux/version.h>
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0))
#include <linux/sched/mm.h>
#endif
#include <linux/mman.h>
#include <linux/fs.h>
#include <linux/string.h>
#define ARC_PATH_MAX 256
uintptr_t get_module_base(struct driver_session *sess, char *name)
{
	struct mm_struct *mm;
	struct vm_area_struct *vma;
	uintptr_t base_addr = 0;
#if KH_HAVE_VMA_ITER
	struct vma_iterator vmi;
#endif
	if (!sess || !sess->task)
		return 0;
	mm = kh_get_task_mm(sess->task);
	if (!mm)
		return 0;
	kh_mmap_read_lock(mm);
#if KH_HAVE_VMA_ITER
	vma_iter_init(&vmi, mm, 0);
	for_each_vma(vmi, vma)
#else
	for (vma = mm->mmap; vma; vma = vma->vm_next)
#endif
	{
		char buf[ARC_PATH_MAX];
		char *path_nm = "";
		if (vma->vm_file)
		{
			path_nm = wind_file_path(vma->vm_file, buf, ARC_PATH_MAX - 1);
			if (!IS_ERR(path_nm) && !strcmp(kbasename(path_nm), name))
			{
				base_addr = vma->vm_start -
					    (uintptr_t)(vma->vm_pgoff << PAGE_SHIFT);
				break;
			}
		}
	}
	kh_mmap_read_unlock(mm);
	wind_mmput(mm);
	return base_addr;
}
