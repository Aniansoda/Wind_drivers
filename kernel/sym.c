#include "sym.h"
#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/io.h>
#include <linux/vmalloc.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
typedef pte_t (*contpte_ptep_get_fn)(pte_t *, pte_t);
static contpte_ptep_get_fn g_contpte_ptep_get = NULL;
typedef unsigned long (*arch_clear_user_fn)(void __user *, unsigned long);
static arch_clear_user_fn g_arch_clear_user = NULL;
typedef int (*set_memory_fn)(unsigned long, int);
static set_memory_fn g_set_memory_rw = NULL;
static set_memory_fn g_set_memory_ro = NULL;
typedef void (*mmput_fn)(struct mm_struct *);
static mmput_fn g_mmput = NULL;
typedef void (*iounmap_fn)(volatile void __iomem *);
static iounmap_fn g_iounmap = NULL;
typedef int (*remap_pfn_range_fn)(struct vm_area_struct *, unsigned long,
				  unsigned long, unsigned long, pgprot_t);
static remap_pfn_range_fn g_remap_pfn_range = NULL;
typedef unsigned long (*vm_mmap_fn)(struct file *, unsigned long, unsigned long,
				    unsigned long, unsigned long, unsigned long);
typedef struct vm_area_struct *(*find_vma_fn)(struct mm_struct *, unsigned long);
typedef int (*vm_munmap_fn)(unsigned long, size_t);
static vm_mmap_fn g_vm_mmap = NULL;
static find_vma_fn g_find_vma = NULL;
static vm_munmap_fn g_vm_munmap = NULL;
typedef void (*free_vm_area_fn)(struct vm_struct *);
typedef void (*vunmap_fn)(const void *);
typedef struct vm_struct *(*get_vm_area_caller_fn)(unsigned long, unsigned long,
						   unsigned long, unsigned long,
						   const void *);
typedef int (*ioremap_page_range_fn)(unsigned long, unsigned long,
				     phys_addr_t, pgprot_t);
static free_vm_area_fn g_free_vm_area = NULL;
static vunmap_fn g_vunmap = NULL;
static get_vm_area_caller_fn g_get_vm_area_caller = NULL;
static ioremap_page_range_fn g_ioremap_page_range = NULL;
typedef struct file *(*filp_open_fn)(const char *, int, umode_t);
typedef ssize_t (*kernel_read_fn)(struct file *, void *, size_t, loff_t *);
typedef char *(*file_path_fn)(struct file *, char *, int);
static filp_open_fn g_filp_open = NULL;
static kernel_read_fn g_kernel_read = NULL;
static file_path_fn g_file_path = NULL;
typedef int (*misc_register_fn)(struct miscdevice *);
typedef void (*misc_deregister_fn)(struct miscdevice *);
static misc_register_fn g_misc_register = NULL;
static misc_deregister_fn g_misc_deregister = NULL;
typedef struct sock *(*netlink_kernel_create_fn)(struct net *, int,
						 struct netlink_kernel_cfg *);
typedef struct sock *(*netlink_kernel_create_mod_fn)(struct net *, int,
						     struct module *,
						     struct netlink_kernel_cfg *);
typedef void (*netlink_kernel_release_fn)(struct sock *);
typedef int (*netlink_unicast_fn)(struct sock *, struct sk_buff *, u32, int);
typedef struct sk_buff *(*alloc_skb_fn)(unsigned int, gfp_t, int, int);
static netlink_kernel_create_fn g_netlink_kernel_create = NULL;
static netlink_kernel_create_mod_fn g_netlink_kernel_create_mod = NULL;
static netlink_kernel_release_fn g_netlink_kernel_release = NULL;
static netlink_unicast_fn g_netlink_unicast = NULL;
static alloc_skb_fn g_alloc_skb = NULL;
typedef struct perf_event *(*register_user_hw_breakpoint_fn)(struct perf_event_attr *,
							     perf_overflow_handler_t,
							     void *, struct task_struct *);
typedef void (*unregister_hw_breakpoint_fn)(struct perf_event *);
static register_user_hw_breakpoint_fn g_register_user_hw_breakpoint = NULL;
static unregister_hw_breakpoint_fn g_unregister_hw_breakpoint = NULL;
typedef struct perf_event * __percpu *(*register_wide_hw_breakpoint_fn)(struct perf_event_attr *,
								       perf_overflow_handler_t,
								       void *);
typedef void (*unregister_wide_hw_breakpoint_fn)(struct perf_event * __percpu *);
static register_wide_hw_breakpoint_fn g_register_wide_hw_breakpoint = NULL;
static unregister_wide_hw_breakpoint_fn g_unregister_wide_hw_breakpoint = NULL;
typedef void (*fpsimd_preserve_fn)(void);
static fpsimd_preserve_fn g_fpsimd_preserve = NULL;
typedef void (*kthread_use_mm_fn)(struct mm_struct *);
typedef void (*kthread_unuse_mm_fn)(struct mm_struct *);
static kthread_use_mm_fn g_kthread_use_mm = NULL;
static kthread_unuse_mm_fn g_kthread_unuse_mm = NULL;
typedef long (*copy_from_user_nofault_fn)(void *, const void __user *, size_t);
typedef long (*copy_to_user_nofault_fn)(void __user *, const void *, size_t);
static copy_from_user_nofault_fn g_copy_from_user_nofault = NULL;
static copy_to_user_nofault_fn g_copy_to_user_nofault = NULL;
static unsigned long wind_kprobe_resolve(const char *name)
{
	struct kprobe kp;
	unsigned long addr;
	int ret;
	memset(&kp, 0, sizeof(kp));
	kp.symbol_name = name;
	ret = register_kprobe(&kp);
	if (ret < 0)
		return 0;
	addr = (unsigned long)kp.addr;
	unregister_kprobe(&kp);
	return addr;
}
struct kprobe *wind_kprobe_register_symbol(const char *name,
					  int (*pre)(struct kprobe *, struct pt_regs *),
					  void (*post)(struct kprobe *, struct pt_regs *, unsigned long))
{
	struct kprobe *kp;
	kp = kzalloc(sizeof(*kp), GFP_KERNEL);
	if (!kp)
		return NULL;
	kp->symbol_name = name;
	kp->pre_handler = pre;
	kp->post_handler = post;
	if (register_kprobe(kp) < 0) {
		kfree(kp);
		return NULL;
	}
	return kp;
}
void wind_kprobe_unregister_symbol(struct kprobe *kp)
{
	if (!kp)
		return;
	unregister_kprobe(kp);
	kfree(kp);
}
typedef unsigned long (*kallsyms_lookup_name_fn)(const char *name);
static kallsyms_lookup_name_fn g_kallsyms_lookup_name = NULL;
unsigned long wind_kallsyms_lookup_name(const char *name)
{
	if (!g_kallsyms_lookup_name || !name)
		return 0;
	return g_kallsyms_lookup_name(name);
}
static inline bool wind_pte_valid_cont(pte_t pte)
{
	return (pte_val(pte) & PTE_VALID) && (pte_val(pte) & PTE_CONT);
}
pte_t wind_ptep_get(pte_t *ptep)
{
	pte_t pte = READ_ONCE(*ptep);
	if (g_contpte_ptep_get && wind_pte_valid_cont(pte))
		return g_contpte_ptep_get(ptep, pte);
	return pte;
}
unsigned long wind_clear_user(void __user *to, unsigned long n)
{
	unsigned long i;
	char __user *p;
	if (g_arch_clear_user)
		return g_arch_clear_user(to, n);
	p = (char __user *)to;
	for (i = 0; i < n; i++) {
		if (put_user(0, p + i))
			return n - i;
	}
	return 0;
}
int wind_set_memory_rw(unsigned long addr, int numpages)
{
	if (!g_set_memory_rw)
		return -EOPNOTSUPP;
	return g_set_memory_rw(addr, numpages);
}
int wind_set_memory_ro(unsigned long addr, int numpages)
{
	if (!g_set_memory_ro)
		return -EOPNOTSUPP;
	return g_set_memory_ro(addr, numpages);
}
int wind_kthread_use_mm(struct mm_struct *mm)
{
	if (!mm)
		return -EINVAL;
	if (!g_kthread_use_mm)
		return -EOPNOTSUPP;
	g_kthread_use_mm(mm);
	return 0;
}
void wind_kthread_unuse_mm(struct mm_struct *mm)
{
	if (!mm || !g_kthread_unuse_mm)
		return;
	g_kthread_unuse_mm(mm);
}
void wind_mmput(struct mm_struct *mm)
{
	if (g_mmput)
		g_mmput(mm);
}
void wind_iounmap(volatile void __iomem *addr)
{
	if (g_iounmap)
		g_iounmap(addr);
}
int wind_remap_pfn_range(struct vm_area_struct *vma, unsigned long addr,
			 unsigned long pfn, unsigned long size, pgprot_t prot)
{
	if (!g_remap_pfn_range)
		return -EOPNOTSUPP;
	return g_remap_pfn_range(vma, addr, pfn, size, prot);
}
unsigned long wind_vm_mmap(struct file *file, unsigned long addr,
			   unsigned long len, unsigned long prot,
			   unsigned long flag, unsigned long offset)
{
	if (!g_vm_mmap)
		return -ENOMEM;
	return g_vm_mmap(file, addr, len, prot, flag, offset);
}
struct vm_area_struct *wind_find_vma(struct mm_struct *mm, unsigned long addr)
{
	if (!g_find_vma)
		return NULL;
	return g_find_vma(mm, addr);
}
int wind_vm_munmap(unsigned long start, size_t len)
{
	if (!g_vm_munmap)
		return -EOPNOTSUPP;
	return g_vm_munmap(start, len);
}
void wind_free_vm_area(struct vm_struct *area)
{
	if (g_free_vm_area)
		g_free_vm_area(area);
}
void wind_vunmap(const void *addr, struct vm_struct *area)
{
	if (g_vunmap) {
		g_vunmap(addr);
		return;
	}
	if (g_free_vm_area && area)
		g_free_vm_area(area);
}
struct vm_struct *wind_get_vm_area_caller(unsigned long size, unsigned long flags,
					  unsigned long start, unsigned long end,
					  const void *caller)
{
	if (!g_get_vm_area_caller)
		return NULL;
	return g_get_vm_area_caller(size, flags, start, end, caller);
}
int wind_ioremap_page_range(unsigned long addr, unsigned long end,
			    phys_addr_t phys_addr, pgprot_t prot)
{
	if (!g_ioremap_page_range)
		return -EOPNOTSUPP;
	return g_ioremap_page_range(addr, end, phys_addr, prot);
}
struct file *wind_filp_open(const char *filename, int flags, umode_t mode)
{
	if (!g_filp_open)
		return ERR_PTR(-EOPNOTSUPP);
	return g_filp_open(filename, flags, mode);
}
ssize_t wind_kernel_read(struct file *file, void *buf, size_t count, loff_t *pos)
{
	if (!g_kernel_read)
		return -EOPNOTSUPP;
	return g_kernel_read(file, buf, count, pos);
}
char *wind_file_path(struct file *filp, char *buf, int buflen)
{
	if (!g_file_path)
		return ERR_PTR(-EOPNOTSUPP);
	return g_file_path(filp, buf, buflen);
}
int wind_misc_register(struct miscdevice *misc)
{
	if (!g_misc_register)
		return -EOPNOTSUPP;
	return g_misc_register(misc);
}
void wind_misc_deregister(struct miscdevice *misc)
{
	if (g_misc_deregister)
		g_misc_deregister(misc);
}
struct sock *wind_netlink_kernel_create(struct net *net, int unit,
					struct netlink_kernel_cfg *cfg)
{
	if (g_netlink_kernel_create)
		return g_netlink_kernel_create(net, unit, cfg);
	if (g_netlink_kernel_create_mod)
		return g_netlink_kernel_create_mod(net, unit, THIS_MODULE, cfg);
	return NULL;
}
void wind_netlink_kernel_release(struct sock *sk)
{
	if (g_netlink_kernel_release && sk)
		g_netlink_kernel_release(sk);
}
int wind_netlink_unicast(struct sock *ssk, struct sk_buff *skb, u32 portid, int nonblock)
{
	if (!g_netlink_unicast)
		return -EOPNOTSUPP;
	return g_netlink_unicast(ssk, skb, portid, nonblock);
}
struct sk_buff *wind_alloc_skb(unsigned int size, gfp_t gfp)
{
	if (!g_alloc_skb)
		return NULL;
	return g_alloc_skb(size, gfp, 0, -1);
}
bool wind_netlink_available(void)
{
	return (g_netlink_kernel_create || g_netlink_kernel_create_mod) &&
	       g_netlink_kernel_release && g_netlink_unicast && g_alloc_skb;
}
struct perf_event *wind_register_user_hw_breakpoint(struct perf_event_attr *attr,
						    wind_perf_overflow_handler_t triggered,
						    void *context, struct task_struct *tsk)
{
	if (!g_register_user_hw_breakpoint)
		return ERR_PTR(-EOPNOTSUPP);
	return g_register_user_hw_breakpoint(attr, (perf_overflow_handler_t)triggered,
					     context, tsk);
}
void wind_unregister_hw_breakpoint(struct perf_event *bp)
{
	if (g_unregister_hw_breakpoint)
		g_unregister_hw_breakpoint(bp);
}
struct perf_event * __percpu *wind_register_wide_hw_breakpoint(struct perf_event_attr *attr,
							       wind_perf_overflow_handler_t triggered,
							       void *context)
{
	if (!g_register_wide_hw_breakpoint)
		return (struct perf_event * __percpu *)ERR_PTR(-EOPNOTSUPP);
	return g_register_wide_hw_breakpoint(attr, (perf_overflow_handler_t)triggered,
					     context);
}
void wind_unregister_wide_hw_breakpoint(struct perf_event * __percpu *cpu_events)
{
	if (g_unregister_wide_hw_breakpoint && cpu_events)
		g_unregister_wide_hw_breakpoint(cpu_events);
}
bool wind_fpsimd_preserve_current_state(void)
{
	if (!g_fpsimd_preserve)
		return false;
	g_fpsimd_preserve();
	return true;
}
long wind_copy_from_user_nofault(void *dst, const void __user *src, size_t size)
{
	if (!g_copy_from_user_nofault)
		return -EFAULT;
	return g_copy_from_user_nofault(dst, src, size);
}
long wind_copy_to_user_nofault(void __user *dst, const void *src, size_t size)
{
	if (!g_copy_to_user_nofault)
		return -EFAULT;
	return g_copy_to_user_nofault(dst, src, size);
}
int wind_sym_init(void)
{
	g_contpte_ptep_get = (contpte_ptep_get_fn)wind_kprobe_resolve("contpte_ptep_get");
	g_arch_clear_user = (arch_clear_user_fn)wind_kprobe_resolve("__arch_clear_user");
	g_set_memory_rw = (set_memory_fn)wind_kprobe_resolve("set_memory_rw");
	g_set_memory_ro = (set_memory_fn)wind_kprobe_resolve("set_memory_ro");
	g_mmput = (mmput_fn)wind_kprobe_resolve("mmput");
	g_iounmap = (iounmap_fn)wind_kprobe_resolve("iounmap");
	g_remap_pfn_range = (remap_pfn_range_fn)wind_kprobe_resolve("remap_pfn_range");
	g_vm_mmap = (vm_mmap_fn)wind_kprobe_resolve("vm_mmap");
	g_find_vma = (find_vma_fn)wind_kprobe_resolve("find_vma");
	g_vm_munmap = (vm_munmap_fn)wind_kprobe_resolve("vm_munmap");
	g_free_vm_area = (free_vm_area_fn)wind_kprobe_resolve("free_vm_area");
	g_vunmap = (vunmap_fn)wind_kprobe_resolve("vunmap");
	g_get_vm_area_caller = (get_vm_area_caller_fn)wind_kprobe_resolve("__get_vm_area_caller");
	g_ioremap_page_range = (ioremap_page_range_fn)wind_kprobe_resolve("ioremap_page_range");
	g_filp_open = (filp_open_fn)wind_kprobe_resolve("filp_open");
	g_kernel_read = (kernel_read_fn)wind_kprobe_resolve("kernel_read");
	g_file_path = (file_path_fn)wind_kprobe_resolve("file_path");
	g_register_user_hw_breakpoint = (register_user_hw_breakpoint_fn)wind_kprobe_resolve("register_user_hw_breakpoint");
	g_unregister_hw_breakpoint = (unregister_hw_breakpoint_fn)wind_kprobe_resolve("unregister_hw_breakpoint");
	g_register_wide_hw_breakpoint = (register_wide_hw_breakpoint_fn)
		wind_kprobe_resolve("register_wide_hw_breakpoint");
	g_unregister_wide_hw_breakpoint = (unregister_wide_hw_breakpoint_fn)
		wind_kprobe_resolve("unregister_wide_hw_breakpoint");
	g_fpsimd_preserve = (fpsimd_preserve_fn)
		wind_kprobe_resolve("fpsimd_preserve_current_state");
	g_copy_from_user_nofault = (copy_from_user_nofault_fn)wind_kprobe_resolve("copy_from_user_nofault");
	g_copy_to_user_nofault = (copy_to_user_nofault_fn)wind_kprobe_resolve("copy_to_user_nofault");
	g_misc_register = (misc_register_fn)wind_kprobe_resolve("misc_register");
	g_misc_deregister = (misc_deregister_fn)wind_kprobe_resolve("misc_deregister");
	g_netlink_kernel_create = (netlink_kernel_create_fn)wind_kprobe_resolve("netlink_kernel_create");
	if (!g_netlink_kernel_create)
		g_netlink_kernel_create_mod = (netlink_kernel_create_mod_fn)
			wind_kprobe_resolve("__netlink_kernel_create");
	g_netlink_kernel_release = (netlink_kernel_release_fn)wind_kprobe_resolve("netlink_kernel_release");
	if (!g_netlink_kernel_release)
		g_netlink_kernel_release = (netlink_kernel_release_fn)
			wind_kprobe_resolve("__netlink_kernel_release");
	g_netlink_unicast = (netlink_unicast_fn)wind_kprobe_resolve("netlink_unicast");
	g_alloc_skb = (alloc_skb_fn)wind_kprobe_resolve("__alloc_skb");
	g_kthread_use_mm = (kthread_use_mm_fn)wind_kprobe_resolve("kthread_use_mm");
	g_kthread_unuse_mm = (kthread_unuse_mm_fn)wind_kprobe_resolve("kthread_unuse_mm");
	g_kallsyms_lookup_name = (kallsyms_lookup_name_fn)wind_kprobe_resolve("kallsyms_lookup_name");
	pr_info("wind: sym misc=%px/%px nl=%px/%px/%px/%px skb=%px\n",
		(void *)g_misc_register, (void *)g_misc_deregister,
		(void *)g_netlink_kernel_create, (void *)g_netlink_kernel_create_mod,
		(void *)g_netlink_kernel_release, (void *)g_netlink_unicast,
		(void *)g_alloc_skb);
	pr_info("wind: sym use_mm=%px/%px\n",
		(void *)g_kthread_use_mm, (void *)g_kthread_unuse_mm);
	if (!g_kthread_use_mm || !g_kthread_unuse_mm)
		pr_warn("wind: kthread_use_mm 未解析到, 影子页跳板不可用\n");
	if (!g_kallsyms_lookup_name)
		pr_warn("wind: kallsyms_lookup_name 未解析到, ftrace hook do_mem_abort 不可用\n");
	pr_info("wind: sym vmap=%px/%px/%px/%px filp=%px kread=%px fpath=%px hwbp=%px/%px/%px nofault=%px/%px misc=%px/%px\n",
		(void *)g_free_vm_area, (void *)g_vunmap, (void *)g_get_vm_area_caller, (void *)g_ioremap_page_range,
		(void *)g_filp_open, (void *)g_kernel_read, (void *)g_file_path,
		(void *)g_register_user_hw_breakpoint, (void *)g_unregister_hw_breakpoint,
		(void *)g_register_wide_hw_breakpoint,
		(void *)g_copy_from_user_nofault, (void *)g_copy_to_user_nofault,
		(void *)g_misc_register, (void *)g_misc_deregister);
	return 0;
}
void wind_sym_exit(void)
{
	g_contpte_ptep_get = NULL;
	g_arch_clear_user = NULL;
	g_set_memory_rw = NULL;
	g_set_memory_ro = NULL;
	g_mmput = NULL;
	g_iounmap = NULL;
	g_remap_pfn_range = NULL;
	g_vm_mmap = NULL;
	g_find_vma = NULL;
	g_vm_munmap = NULL;
	g_free_vm_area = NULL;
	g_vunmap = NULL;
	g_get_vm_area_caller = NULL;
	g_ioremap_page_range = NULL;
	g_filp_open = NULL;
	g_kernel_read = NULL;
	g_file_path = NULL;
	g_register_user_hw_breakpoint = NULL;
	g_unregister_hw_breakpoint = NULL;
	g_register_wide_hw_breakpoint = NULL;
	g_unregister_wide_hw_breakpoint = NULL;
	g_fpsimd_preserve = NULL;
	g_copy_from_user_nofault = NULL;
	g_copy_to_user_nofault = NULL;
	g_misc_register = NULL;
	g_misc_deregister = NULL;
	g_netlink_kernel_create = NULL;
	g_netlink_kernel_create_mod = NULL;
	g_netlink_kernel_release = NULL;
	g_netlink_unicast = NULL;
	g_alloc_skb = NULL;
	g_kthread_use_mm = NULL;
	g_kthread_unuse_mm = NULL;
}
