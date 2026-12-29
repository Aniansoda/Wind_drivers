#ifndef _MEMORY_H_
#define _MEMORY_H_
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/mm_types.h>
#include <linux/vmalloc.h>
#include <linux/version.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
#include <linux/pgtable.h>
#else
#include <asm/pgtable.h>
#endif
#include <linux/spinlock.h>
#include "comm.h"
struct wind_phys_map {
	struct vm_struct *area;
	void *addr;
};
struct driver_session
{
	struct task_struct *task;
	struct mm_struct *mm_pin;
	pid_t tgid;                 /* 绑定目标的 tgid，仅用于状态报告 */
	int read_mode;
	bool bound;
	spinlock_t lock;
};
#define WIND_HAVE_TR_STATS 1
struct wind_map_stats
{
	uint64_t reads;
	uint64_t hits;
	uint64_t misses;
	uint64_t evicts;
	uint64_t cached;
	uint64_t tr_hits;
	uint64_t tr_misses;
};
void wind_map_cache_purge(void);
void wind_map_cache_get_stats(struct wind_map_stats *out);
void wind_tr_cache_purge(void);
phys_addr_t translate_linear_address(struct mm_struct *mm, uintptr_t va);
bool wind_is_user_va(struct mm_struct *mm, unsigned long va);
bool wind_pa_is_ram(phys_addr_t pa);
bool wind_pa_is_user_data(phys_addr_t pa);
bool wind_pa_may_write(phys_addr_t pa);
int wind_xfer_last(char *buf, size_t len);
u64 wind_pte_read_cached(struct mm_struct *mm, unsigned long va, int *err);
int wind_pte_write_cached(struct mm_struct *mm, unsigned long va, pteval_t mask,
			  pteval_t val);
int wind_force_kernel_page_rw(unsigned long va, bool writable);
int wind_kernel_page_ro_state(unsigned long va, bool *is_ro);
int wind_va_to_pa(unsigned long va, phys_addr_t *pa_out);
int wind_patch_kernel_text(unsigned long va, const void *buf, size_t len);
int wind_shadow_pte_set(struct mm_struct *mm, unsigned long va, pteval_t mask, pteval_t val);
pteval_t wind_shadow_pte_get(struct mm_struct *mm, unsigned long va, int *err);
struct wind_pte_pin {
	struct wind_phys_map map;
	pteval_t *pte;
	bool valid;
};
int wind_pte_pin(struct mm_struct *mm, unsigned long va, struct wind_pte_pin *pin);
void wind_pte_unpin(struct wind_pte_pin *pin);
pteval_t wind_pte_pin_get(struct wind_pte_pin *pin);
void wind_pte_pin_write(struct wind_pte_pin *pin, unsigned long va,
			pteval_t mask, pteval_t val);
bool wind_read_process_va(struct mm_struct *mm, uintptr_t va, void *buf, size_t size);
bool wind_write_process_va(struct mm_struct *mm, uintptr_t va, const void *buf, size_t size);
int wind_patch_process_code(struct mm_struct *mm, unsigned long va,
			    const void *buf, size_t len);
unsigned long wind_map_exec_page_in(struct mm_struct *mm, unsigned long hint);
int wind_unmap_in(struct mm_struct *mm, unsigned long addr, unsigned long len);
void wind_flush_code(void *kaddr, size_t len);
void wind_flush_kernel_code(void *kaddr, size_t len);
struct wind_shadow {
	struct page *page;
	struct page *orig;
	struct wind_pte_pin pin;
	pteval_t saved;
	void *kva;
	bool remapped;
	bool exec_ok;
};
int wind_shadow_attach(struct mm_struct *mm, unsigned long va, struct wind_shadow *sh);
int wind_shadow_detach(struct mm_struct *mm, unsigned long va, struct wind_shadow *sh);
bool read_physical_address(phys_addr_t pa, void __user *buffer, size_t size, int mode);
bool write_physical_address(phys_addr_t pa, const void __user *buffer, size_t size, int mode);
bool read_process_memory(struct driver_session *sess, uintptr_t addr, void __user *buffer, size_t size);
bool write_process_memory(struct driver_session *sess, uintptr_t addr, const void __user *buffer, size_t size);
long read_process_memory_batch(struct driver_session *sess, PBATCH_REQUEST req);
long write_process_memory_batch(struct driver_session *sess, PBATCH_REQUEST req);
int mmap_process_memory(struct driver_session *sess, struct vm_area_struct *vma,
                        uintptr_t target_va, size_t length);
struct driver_session *session_create(void);
void session_bind(struct driver_session *sess, pid_t pid);
void session_destroy(struct driver_session *sess);
/* 取一份带引用的 mm（调用方必须 wind_mmput 归还），目标已退出时返回 NULL */
struct mm_struct *session_get_mm(struct driver_session *sess);
/*
 * 目标进程被 -9 / 崩溃后，task->mm 会变成 NULL，而旧代码只把 task->mm 当
 * “会话是否有效”的判据，且没有任何复位路径 —— 于是所有操作恒返回 -ENOTCONN，
 * 只有 OP_BIND 能救，但目标是死的时 BIND 返回 -ESRCH，形成死锁。
 *
 * session_revalidate() 在每个分发入口做一次惰性校验：
 *   - 目标已退出/已 exit_mm → 就地拆会话（释放 mm 引用、put_task_struct），返回 false；
 *   - 目标还活着但 mm 变了 → 换成新的 mm 引用；
 * 这样客户端只要重新 BIND 就能自愈，且不会把死进程的整个地址空间钉住。
 */
bool session_revalidate(struct driver_session *sess);
void session_reset(struct driver_session *sess);
#endif
