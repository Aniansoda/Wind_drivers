#ifndef _UXN_H_
#define _UXN_H_

#include <linux/types.h>
#include <linux/uaccess.h>

#define UXN_BIT   (1ULL << 54)
#define UXN_MARK  (1ULL << 58)

#define UXN_ACTION_QUERY	0
#define UXN_ACTION_ARM		1
#define UXN_ACTION_DISARM	2

#define UXN_MAX_PAGES		16
/* 目标进程退出后回收它名下的槽位（还原 PTE + 清槽） */
int uxn_release_pid(pid_t pid);

struct uxn_request {
	__s32 pid;
	__u32 action;
	__u64 addr;
	__u64 orig_pte;
	__u32 state;
	__u32 reserved;
};

int  uxn_module_init(void);
void uxn_module_exit(void);
long uxn_control(void __user *arg);
int  uxn_page_armed(unsigned long va);

#endif
