#include <linux/module.h>
extern bool g_wind_unloading;
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/version.h>
#include <linux/mman.h>
#include <linux/sched.h>
#include <linux/version.h>
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0))
#include <linux/sched/mm.h>
#endif
#include <linux/sched/task.h>
#include <linux/kthread.h>
#include <linux/wait.h>
#include <linux/completion.h>
#include <linux/mutex.h>
#include <linux/vmalloc.h>
#include <linux/uaccess.h>
#include <linux/pid.h>
#include <linux/highmem.h>
#include "compat.h"
#include "sym.h"
#include "memory.h"
#include "sharemem.h"
#include "comm.h"
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
#include <linux/pgtable.h>
#else
#include <asm/pgtable.h>
#endif
extern char g_wind_diag_sm[192];
static unsigned long sm_va_pfn(struct mm_struct *mm, unsigned long va)
{
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	pte_t *ptep;
	if (!mm)
		return 0;
	pgd = pgd_offset(mm, va);
	if (pgd_none(*pgd) || pgd_bad(*pgd))
		return 0;
	p4d = p4d_offset(pgd, va);
	if (p4d_none(*p4d) || p4d_bad(*p4d))
		return 0;
	pud = pud_offset(p4d, va);
	if (pud_none(*pud) || pud_bad(*pud))
		return 0;
	pmd = pmd_offset(pud, va);
	if (pmd_none(*pmd) || pmd_bad(*pmd))
		return 0;
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 5, 0))
	ptep = (pte_t *)pmd_page_vaddr(*pmd) + pte_index(va);
#else
	ptep = pte_offset_kernel(pmd, va);
#endif
	if (!ptep || !pte_present(*ptep))
		return 0;
	return pte_pfn(*ptep);
}
#define SM_MAX_REGIONS   SHAREMEM_MAX_REGIONS
struct sm_region {
	struct mm_struct *target_mm;
	struct mm_struct *caller_mm;
	u64    target_va;
	u64    caller_va;
	u64    size;
	struct page **pages;
	unsigned int nr_pages;
	pid_t  owner_tgid;      /* 申请这块共享页的客户端，进程死了要整块回收 */
	int    inited;
};
static DEFINE_MUTEX(g_sm_lock);
static struct sm_region g_sm_regions[SM_MAX_REGIONS];

/*
 * 回收一块 region：先把两侧的 PFNMAP VMA 撤掉，再归还物理页。
 * 只 __free_page 不撤 VMA 的话，用户态那块映射还指着已经还给 buddy 的页
 * —— 谁再访问就是 UAF / 读写到别人的内存。
 * wind_unmap_in() 内部自己 mmget_not_zero/mmput，目标已死时安全返回 -ESRCH。
 */
static void sm_region_release(struct sm_region *r)
{
	unsigned int k;

	if (!r || !r->inited)
		return;
	if (r->target_mm && r->target_va && r->size)
		(void)wind_unmap_in(r->target_mm,
				    (unsigned long)r->target_va,
				    (unsigned long)r->size);
	if (r->caller_mm && r->caller_va && r->size)
		(void)wind_unmap_in(r->caller_mm,
				    (unsigned long)r->caller_va,
				    (unsigned long)r->size);
	for (k = 0; k < r->nr_pages; ++k) {
		if (r->pages && r->pages[k])
			__free_page(r->pages[k]);
	}
	if (r->pages)
		kvfree(r->pages);
	memset(r, 0, sizeof(*r));
}
struct sm_mmap_work {
	struct mm_struct *mm;
	unsigned long len;
	unsigned long prot;
	unsigned long addr;
	int ret;
	struct completion done;
};
static int sm_mmap_thread(void *arg)
{
	struct sm_mmap_work *w = arg;
	wind_kthread_use_mm(w->mm);
	w->addr = wind_vm_mmap(NULL, 0, w->len, w->prot,
			  MAP_SHARED | MAP_ANONYMOUS, 0);
	wind_kthread_unuse_mm(w->mm);
	w->ret = IS_ERR_VALUE(w->addr) ? -ENOMEM : 0;
	if (w->ret)
		w->addr = 0;
	complete(&w->done);
	return 0;
}
static unsigned long sm_mmap_in(struct mm_struct *mm, unsigned long len,
				unsigned long prot)
{
	struct sm_mmap_work w;
	struct task_struct *t;
	long wait;
	if (!mm || !len)
		return 0;
	memset(&w, 0, sizeof(w));
	w.mm = mm;
	w.len = len;
	w.prot = prot;
	init_completion(&w.done);
	t = kthread_run(sm_mmap_thread, &w, "wind-smmap");
	if (IS_ERR(t))
		return 0;
	wait = wait_for_completion_killable(&w.done);
	if (wait < 0) {
		wait_for_completion(&w.done);
	}
	return w.ret ? 0 : w.addr;
}
static int sm_remap_in(struct mm_struct *mm, unsigned long va,
		       struct page **pages, unsigned int nr)
{
	struct vm_area_struct *vma;
	unsigned int i;
	int ret = 0;
	mmap_write_lock(mm);
	vma = wind_find_vma(mm, va);
	if (!vma || vma->vm_start > va || vma->vm_end < va + nr * PAGE_SIZE) {
		mmap_write_unlock(mm);
		return -EFAULT;
	}
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0))
	vm_flags_set(vma, VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP);
#elif (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0))
	*(vm_flags_t *)&vma->vm_flags |= VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP;
#else
	vma->vm_flags |= VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP;
#endif
	vma->vm_pgoff = 0;
	{
		pgprot_t prot = vma->vm_page_prot;
		if (vma->vm_flags & VM_WRITE)
			prot = __pgprot(pgprot_val(prot) &
					~(pteval_t)PTE_RDONLY);
		for (i = 0; i < nr; ++i) {
			ret = wind_remap_pfn_range(vma, va + i * PAGE_SIZE,
					      page_to_pfn(pages[i]), PAGE_SIZE,
					      prot);
			if (ret)
				break;
		}
	}
	mmap_write_unlock(mm);
	return ret;
}
int sharemem_alloc(struct mm_struct *target_mm, struct mm_struct *caller_mm,
		   u64 size, u32 prot, u64 *target_va_out, u64 *caller_va_out,
		   u64 *size_out)
{
	struct sm_region *r = NULL;
	struct page **pages;
	unsigned long len, tva, cva;
	unsigned int nr, i;
	int ret = 0;
	if (!target_mm || !caller_mm || !size)
		return -EINVAL;
	if (size > SHAREMEM_MAX_SIZE)
		return -EINVAL;
	len = PAGE_ALIGN(size);
	if (!len)
		return -EINVAL;
	nr = len >> PAGE_SHIFT;
	pages = kvcalloc(nr, sizeof(*pages), GFP_KERNEL);
	if (!pages)
		return -ENOMEM;
	for (i = 0; i < nr; ++i) {
		pages[i] = alloc_page(GFP_KERNEL | __GFP_ZERO);
		if (!pages[i]) {
			ret = -ENOMEM;
			goto free_pages;
		}
	}
	tva = sm_mmap_in(target_mm, len, prot ? prot : (PROT_READ | PROT_WRITE));
	if (!tva) {
		ret = -ENOMEM;
		goto free_pages;
	}
	ret = sm_remap_in(target_mm, tva, pages, nr);
	if (ret) {
		/* 目标侧 VMA 已经建出来了：失败必须撤掉，否则留着指向已释放页的映射 */
		(void)wind_unmap_in(target_mm, tva, len);
		goto free_pages;
	}
	cva = sm_mmap_in(caller_mm, len, prot ? prot : (PROT_READ | PROT_WRITE));
	if (!cva) {
		(void)wind_unmap_in(target_mm, tva, len);
		ret = -ENOMEM;
		goto free_pages;
	}
	ret = sm_remap_in(caller_mm, cva, pages, nr);
	if (ret) {
		(void)wind_unmap_in(target_mm, tva, len);
		(void)wind_unmap_in(caller_mm, cva, len);
		goto free_pages;
	}
	mutex_lock(&g_sm_lock);
	for (i = 0; i < SM_MAX_REGIONS; ++i) {
		if (!g_sm_regions[i].inited) {
			r = &g_sm_regions[i];
			break;
		}
	}
	if (!r) {
		mutex_unlock(&g_sm_lock);
		(void)wind_unmap_in(target_mm, tva, len);
		(void)wind_unmap_in(caller_mm, cva, len);
		ret = -ENOSPC;
		goto free_pages;
	}
	r->target_mm = target_mm;
	r->caller_mm = caller_mm;
	r->target_va = tva;
	r->caller_va = cva;
	r->size = len;
	r->pages = pages;
	r->nr_pages = nr;
	r->owner_tgid = task_tgid_vnr(current);
	r->inited = 1;
	mutex_unlock(&g_sm_lock);
	if (target_va_out)
		*target_va_out = tva;
	if (caller_va_out)
		*caller_va_out = cva;
	if (size_out)
		*size_out = len;
	{
		unsigned long tp = sm_va_pfn(target_mm, tva);
		unsigned long cp = sm_va_pfn(caller_mm, cva);
		snprintf(g_wind_diag_sm, sizeof(g_wind_diag_sm),
			 "alloc size=%lu tva=%llx cva=%llx t_pfn=%lx c_pfn=%lx want=%lx",
			 len, (unsigned long long)tva,
			 (unsigned long long)cva, tp, cp,
			 (unsigned long)page_to_pfn(pages[0]));
	}
	pr_info("[sharemem] alloc target=%llx caller=%llx size=%lu\n",
		(unsigned long long)tva, (unsigned long long)cva, len);
	return 0;
free_pages:
	for (i = 0; i < nr; ++i) {
		if (pages[i])
			__free_page(pages[i]);
	}
	kvfree(pages);
	return ret;
}
int sharemem_free(struct mm_struct *target_mm, u64 target_va)
{
	struct sm_region tmp;
	int found = 0;
	unsigned int i, nr;

	memset(&tmp, 0, sizeof(tmp));
	mutex_lock(&g_sm_lock);
	for (i = 0; i < SM_MAX_REGIONS; ++i) {
		if (g_sm_regions[i].inited &&
		    g_sm_regions[i].target_va == (target_va & PAGE_MASK) &&
		    (!target_mm || g_sm_regions[i].target_mm == target_mm ||
		     g_sm_regions[i].caller_mm == target_mm)) {
			tmp = g_sm_regions[i];
			memset(&g_sm_regions[i], 0, sizeof(g_sm_regions[i]));
			found = 1;
			break;
		}
	}
	mutex_unlock(&g_sm_lock);
	if (!found) {
		return -ENOENT;
	}
	nr = tmp.nr_pages;
	/* 撤 VMA + 归还物理页（可能睡眠，必须在锁外做） */
	sm_region_release(&tmp);
	pr_info("[sharemem] free va=%llx pages=%u\n",
		(unsigned long long)(target_va & PAGE_MASK), nr);
	return 0;
}
void sharemem_release_mm(struct mm_struct *mm)
{
	int i;
	struct sm_region dead[SM_MAX_REGIONS];
	int nd = 0;

	if (!mm)
		return;
	mutex_lock(&g_sm_lock);
	for (i = 0; i < SM_MAX_REGIONS; ++i) {
		struct sm_region *r = &g_sm_regions[i];
		if (!r->inited)
			continue;
		if (r->target_mm != mm && r->caller_mm != mm)
			continue;
		if (nd < SM_MAX_REGIONS) {
			dead[nd++] = *r;
			memset(r, 0, sizeof(*r));
		}
	}
	mutex_unlock(&g_sm_lock);
	for (i = 0; i < nd; ++i)
		sm_region_release(&dead[i]);
}

/*
 * 客户端进程被杀（-9）时回收它申请的全部共享页。
 * 不做这件事：8 个槽位只进不出，第 9 次 OP_MEM_ALLOC 恒 -ENOSPC；
 * 而且每块最多 64MB 的物理页 + 两侧 VMA 会一直留在内存里。
 */
int sharemem_release_owner(pid_t tgid)
{
	struct sm_region dead[SM_MAX_REGIONS];
	int nd = 0, i, n = 0;

	if (tgid <= 0)
		return 0;
	mutex_lock(&g_sm_lock);
	for (i = 0; i < SM_MAX_REGIONS; ++i) {
		struct sm_region *r = &g_sm_regions[i];
		if (!r->inited || r->owner_tgid != tgid)
			continue;
		if (nd < SM_MAX_REGIONS) {
			dead[nd++] = *r;
			memset(r, 0, sizeof(*r));
			n++;
		}
	}
	mutex_unlock(&g_sm_lock);
	for (i = 0; i < nd; ++i)
		sm_region_release(&dead[i]);
	return n;
}

void sharemem_module_exit(void)
{
	int i;
	struct sm_region dead[SM_MAX_REGIONS];
	int nd = 0;

	mutex_lock(&g_sm_lock);
	for (i = 0; i < SM_MAX_REGIONS; ++i) {
		struct sm_region *r = &g_sm_regions[i];
		if (!r->inited)
			continue;
		if (nd < SM_MAX_REGIONS) {
			dead[nd++] = *r;
			memset(r, 0, sizeof(*r));
		}
	}
	mutex_unlock(&g_sm_lock);
	for (i = 0; i < nd; ++i)
		sm_region_release(&dead[i]);
}
int sharemem_module_init(void)
{
	memset(g_sm_regions, 0, sizeof(g_sm_regions));
	return 0;
}
