#ifndef _KH_COMPAT_H_
#define _KH_COMPAT_H_
#include <generated/uapi/linux/version.h>
#include <linux/mm.h>
#include <linux/rwsem.h>
#include <linux/io.h>
#include <linux/sched.h>
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0))
#include <linux/sched/mm.h>
#endif
#include <linux/highmem.h>
#include <asm/cacheflush.h>
#include <asm/cache.h>
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0))
#include <linux/mmap_lock.h>
#define kh_mmap_read_lock(mm)   mmap_read_lock(mm)
#define kh_mmap_read_unlock(mm) mmap_read_unlock(mm)
#else
#define kh_mmap_read_lock(mm)   down_read(&(mm)->mmap_sem)
#define kh_mmap_read_unlock(mm) up_read(&(mm)->mmap_sem)
#define mmap_read_lock(mm)        down_read(&(mm)->mmap_sem)
#define mmap_read_unlock(mm)      up_read(&(mm)->mmap_sem)
#define mmap_write_lock(mm)       down_write(&(mm)->mmap_sem)
#define mmap_write_unlock(mm)     up_write(&(mm)->mmap_sem)
#endif
static inline struct mm_struct *kh_get_task_mm(struct task_struct *task)
{
	struct mm_struct *mm;
	task_lock(task);
	mm = task->mm;
	if (mm && !(task->flags & PF_KTHREAD))
		mmget(mm);
	else
		mm = NULL;
	task_unlock(task);
	return mm;
}
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0))
#define kh_copy_from_kernel_nofault(dst, src, size) \
	copy_from_kernel_nofault(dst, src, size)
#else
#define kh_copy_from_kernel_nofault(dst, src, size) \
	probe_kernel_read(dst, src, size)
#endif
#define KH_HAVE_P4D 1
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0))
#define kh_ptep_get(ptep) ptep_get(ptep)
#else
#define kh_ptep_get(ptep) (*(ptep))
#endif
#define KH_HAVE_VMA_ITER (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0))
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 5, 0))
#define kh_get_user_pages_remote(mm, start, nr, flags, pages) \
	get_user_pages_remote(mm, start, nr, flags, pages, NULL)
#elif (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0))
#define kh_get_user_pages_remote(mm, start, nr, flags, pages) \
	get_user_pages_remote(mm, start, nr, flags, pages, NULL, NULL)
#elif (LINUX_VERSION_CODE >= KERNEL_VERSION(4, 20, 0))
#define kh_get_user_pages_remote(mm, start, nr, flags, pages) \
	get_user_pages_remote(current, mm, start, nr, flags, pages, NULL, NULL)
#else
/* 4.9 ~ 4.19: 都没有 locked 指针参数，7 个参数（4.9 也已经是 gup_flags 形式） */
#define kh_get_user_pages_remote(mm, start, nr, flags, pages) \
	get_user_pages_remote(current, mm, start, nr, flags, pages, NULL)
#endif

/* --- 4.9 缺的 API / 常量（后面几个是 4.10~4.17 才有的） --- */
#ifndef PageTable
#define PageTable(page)	0		/* 4.10 才提供页表页判定 */
#endif

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE	MAP_FIXED	/* 4.17 才引入，退化成强制定位 */
#endif

#if (LINUX_VERSION_CODE < KERNEL_VERSION(4, 12, 0))
/* 4.12 才有 kvmalloc：老内核退化成 kmalloc（大块走 vmalloc 的分支不启用） */
static inline void *kh_kvmalloc(size_t size, gfp_t flags)
{
	if (size > (8u << 20))
		return NULL;
	return kmalloc(size, flags);
}
#define kvmalloc(size, flags)	kh_kvmalloc((size), (flags))
#define kvfree(ptr)		kfree(ptr)
#endif

/* arm64 thread_struct：5.x 起是 thread.uw.fpsimd_state，4.9~4.19 是 thread.fpsimd_state */
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0))
#define kh_fpsimd_state(thread)	((thread).uw.fpsimd_state)
#else
#define kh_fpsimd_state(thread)	((thread).fpsimd_state)
#endif
#define KH_DCACHE_LINE 64
static inline void kh_dcache_clean_inval_poc(void *addr, size_t size)
{
	unsigned long start = (unsigned long)addr;
	unsigned long end = start + size;
	start &= ~(KH_DCACHE_LINE - 1);
	end = (end + KH_DCACHE_LINE - 1) & ~(KH_DCACHE_LINE - 1);
	for (; start < end; start += KH_DCACHE_LINE)
		asm volatile("dc civac, %0" : : "r" (start) : "memory");
	asm volatile("dsb sy" : : : "memory");
}
#define kh_flush_dcache(addr, size) kh_dcache_clean_inval_poc((addr), (size))
#ifdef arm64_use_ng_mappings
#undef arm64_use_ng_mappings
#endif
#define arm64_use_ng_mappings false
#if (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0)) && !defined(kmap_local_page)
#define kmap_local_page(page)	kmap_atomic(page)
#endif
#if (LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0)) && !defined(kunmap_local)
#define kunmap_local(addr)	kunmap_atomic(addr)
#endif
#if defined(PTE_ADDR_MASK)
#define KH_PTE_PA_MASK	((pteval_t)PTE_ADDR_MASK)
#elif defined(PTE_ADDR_LOW) && defined(PTE_ADDR_HIGH)
#define KH_PTE_PA_MASK	((pteval_t)(PTE_ADDR_LOW | PTE_ADDR_HIGH))
#elif defined(PTE_ADDR_LOW)
#define KH_PTE_PA_MASK	((pteval_t)PTE_ADDR_LOW)
#else
#define KH_PTE_PA_MASK	((pteval_t)(PAGE_MASK & GENMASK_ULL(51, 0)))
#endif
#if defined(CONFIG_ARM64_PA_BITS_52) && defined(PTE_ADDR_HIGH_SHIFT) && \
	defined(PTE_ADDR_HIGH)
#define KH_PHYS_TO_PTE(phys)						\
	((pteval_t)(((phys) | ((u64)(phys) >> PTE_ADDR_HIGH_SHIFT)) &	\
		    KH_PTE_PA_MASK))
#else
#define KH_PHYS_TO_PTE(phys)	((pteval_t)(phys))
#endif
#if defined(CONFIG_PAGE_PINNER) && (LINUX_VERSION_CODE < KERNEL_VERSION(6, 0, 0))
static inline void kh_put_page(struct page *page)
{
	struct page *head = compound_head(page);
	if (page_ref_dec_and_test(head))
		__put_page(head);
}
#else
#define kh_put_page(page)	put_page(page)
#endif
#endif
