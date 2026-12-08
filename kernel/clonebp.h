#ifndef _CLONEBP_H_
#define _CLONEBP_H_
#include <linux/types.h>
#include "comm.h"
#ifdef __KERNEL__
#include <linux/mm.h>
#include <linux/spinlock.h>
#include <linux/sched.h>
struct task_struct;
struct mm_struct;
struct pt_regs;
struct clonebp_page {
	uint64_t va_page;
	unsigned long user_va;
	struct page *orig_page[2];
	struct page *shadow_page;
	pte_t *ptep;
	pteval_t orig_pte;
	spinlock_t lock;
	atomic_t state;
	unsigned int refcnt;
	int inited;
};
struct clonebp_point {
	uint64_t user_addr;
	uint64_t page_base;
	struct clonebp_page *page;
	uint32_t mode;
	uint32_t reg_base;
	uint32_t reg_mask;
	uint64_t reg_val[CLONEBP_REG_MAX];
	uint32_t freg_base;
	uint32_t freg_mask;
	uint32_t freg_val[CLONEBP_FREG_MAX];
	uint32_t freg_width;
	uint64_t freg_val64[CLONEBP_FREG_MAX];
	uint64_t freg_val64_hi[CLONEBP_FREG_MAX];
	uint32_t fpcr_mask;
	uint32_t fpcr_val;
	uint64_t tpidrro_val;
	uint64_t tpidrro_mask;
	uint32_t imm;
	uint32_t flags;
	uint64_t trigger_pc;
	uint64_t hit_addr;
	uint64_t hits;
	uint64_t last_jiffies;
	int active;
};
extern bool g_wind_fp_writeback;
int  clonebp_module_init(void);
void clonebp_module_exit(void);
int  clonebp_set_pid(uint32_t pid, const void __user *ureq);
int  clonebp_remove_all(struct mm_struct *mm);
int  clonebp_clear_records(struct mm_struct *mm, int32_t point_index);
int  clonebp_refresh(struct mm_struct *mm);
int  clonebp_set_record(uint32_t pid, uint32_t point_index,
			const CLONEBP_POINT_CONFIG *cfg);
int  clonebp_get_config(void *uout);
int  clonebp_set_timing(CLONEBP_TIMING_CONFIG *cfg);
int  clonebp_get_timing(CLONEBP_TIMING_CONFIG *cfg);
void clonebp_get_diag(uint32_t *active, uint32_t *pages,
		      uint32_t *brk_hits, uint32_t *tlb_flush);
int  clonebp_get_records(uint32_t point_index, uint32_t start,
			 CLONEBP_RECORD *recs, uint32_t cap, uint32_t *count_out);
void clonebp_fork_pause(struct mm_struct *mm);
void clonebp_fork_resume(struct mm_struct *mm);
void clonebp_release_mm(struct mm_struct *mm);
int cb_el0_sync_core(struct pt_regs *uregs);
int tlbp_rearm_index(uint32_t pid, uint32_t index);
int clonebp_del_slot(uint32_t pid, uint32_t index);
int clonebp_rearm_slot(uint32_t pid, uint32_t index);
int clonebp_last_error(char *buf, size_t len);
bool clonebp_page_armed(unsigned long va);
#endif
#endif
