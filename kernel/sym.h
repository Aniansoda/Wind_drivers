#ifndef _WIND_SYM_H_
#define _WIND_SYM_H_
#include <linux/types.h>
#include <linux/compiler.h>
#include <asm/page.h>
#include <asm/pgtable.h>
struct mm_struct;
struct vm_area_struct;
struct vm_struct;
struct file;
struct perf_event;
struct perf_event_attr;
struct perf_sample_data;
struct pt_regs;
struct task_struct;
struct kprobe;
typedef void (*wind_perf_overflow_handler_t)(struct perf_event *,
					     struct perf_sample_data *,
					     struct pt_regs *);
pte_t wind_ptep_get(pte_t *ptep);
unsigned long wind_clear_user(void __user *to, unsigned long n);
int wind_kthread_use_mm(struct mm_struct *mm);
void wind_kthread_unuse_mm(struct mm_struct *mm);
int wind_set_memory_rw(unsigned long addr, int numpages);
int wind_set_memory_ro(unsigned long addr, int numpages);
void wind_mmput(struct mm_struct *mm);
void wind_iounmap(volatile void __iomem *addr);
int wind_remap_pfn_range(struct vm_area_struct *vma, unsigned long addr,
			 unsigned long pfn, unsigned long size, pgprot_t prot);
unsigned long wind_vm_mmap(struct file *file, unsigned long addr,
			   unsigned long len, unsigned long prot,
			   unsigned long flag, unsigned long offset);
struct vm_area_struct *wind_find_vma(struct mm_struct *mm, unsigned long addr);
int wind_vm_munmap(unsigned long start, size_t len);
void wind_free_vm_area(struct vm_struct *area);
void wind_vunmap(const void *addr, struct vm_struct *area);
struct vm_struct *wind_get_vm_area_caller(unsigned long size, unsigned long flags,
					  unsigned long start, unsigned long end,
					  const void *caller);
int wind_ioremap_page_range(unsigned long addr, unsigned long end,
			    phys_addr_t phys_addr, pgprot_t prot);
struct file *wind_filp_open(const char *filename, int flags, umode_t mode);
ssize_t wind_kernel_read(struct file *file, void *buf, size_t count, loff_t *pos);
char *wind_file_path(struct file *filp, char *buf, int buflen);
struct miscdevice;
int wind_misc_register(struct miscdevice *misc);
void wind_misc_deregister(struct miscdevice *misc);
struct sock;
struct sk_buff;
struct net;
struct netlink_kernel_cfg;
struct sock *wind_netlink_kernel_create(struct net *net, int unit,
					struct netlink_kernel_cfg *cfg);
void wind_netlink_kernel_release(struct sock *sk);
int wind_netlink_unicast(struct sock *ssk, struct sk_buff *skb, u32 portid, int nonblock);
struct sk_buff *wind_alloc_skb(unsigned int size, gfp_t gfp);
bool wind_netlink_available(void);
struct perf_event *wind_register_user_hw_breakpoint(struct perf_event_attr *attr,
						    wind_perf_overflow_handler_t triggered,
						    void *context, struct task_struct *tsk);
void wind_unregister_hw_breakpoint(struct perf_event *bp);
struct perf_event * __percpu *wind_register_wide_hw_breakpoint(struct perf_event_attr *attr,
							      wind_perf_overflow_handler_t triggered,
							      void *context);
void wind_unregister_wide_hw_breakpoint(struct perf_event * __percpu *cpu_events);
bool wind_fpsimd_preserve_current_state(void);
long wind_copy_from_user_nofault(void *dst, const void __user *src, size_t size);
long wind_copy_to_user_nofault(void __user *dst, const void *src, size_t size);
struct kprobe *wind_kprobe_register_symbol(const char *name,
					  int (*pre)(struct kprobe *, struct pt_regs *),
					  void (*post)(struct kprobe *, struct pt_regs *, unsigned long));
void wind_kprobe_unregister_symbol(struct kprobe *kp);
unsigned long wind_kallsyms_lookup_name(const char *name);
int wind_sym_init(void);
void wind_sym_exit(void);
#endif
