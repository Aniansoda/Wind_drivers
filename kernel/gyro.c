#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/fs.h>
#include <linux/elf.h>
#include <linux/string_helpers.h>
#include <linux/percpu.h>
#include <linux/jiffies.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <linux/sched.h>
/* 4.9 没有 linux/sched/mm.h（4.11 才拆出去），统一用版本宏兜住 */
#include <linux/version.h>
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0))
#include <linux/sched/mm.h>
#endif
#include <linux/mm.h>
#include <linux/uaccess.h>
#include <linux/mman.h>
#include <asm/ptrace.h>
#include <linux/smp.h>
#include <linux/workqueue.h>
#include "windcfg.h"
#include <asm/page.h>
#include <asm/memory.h>
#include "sym.h"
#include "gyro.h"
#include "memory.h"
#include "compat.h"
#define SENSOR_EVENT_SIZE       0x68
#define SENSOR_EVENT_TYPE_OFF   0x08
#define SENSOR_EVENT_TYPE_OFF_NDK 0x04
#define SENSOR_EVENT_DATA_OFF   0x18
#define SENSOR_TYPE_GYROSCOPE   4
#define SENSOR_TYPE_GYRO_UNCAL  16
#define GYRO_MAX_EVENTS         1024
struct gyro_lib_cand
{
	const char *name;
	const char *path;
};
static const struct gyro_lib_cand gyro_libs[] = {
	{ "libui.so",            "/system/lib64/libui.so" },
	{ "libsensor.so",        "/system/lib64/libsensor.so" },
	{ "libsensorservice.so", "/system/lib64/libsensorservice.so" },
	{ "libgui.so",           "/system/lib64/libgui.so" },
};
#define GYRO_LIB_COUNT ((int)ARRAY_SIZE(gyro_libs))
static struct perf_event * __percpu *gyro_bp;
static bool gyro_bp_wide = true;
static struct perf_event *gyro_single_bp;
static atomic64_t gyro_hits = ATOMIC64_INIT(0);
static pid_t gyro_pid;
static bool gyro_global = true;
static unsigned long gyro_addr;
static bool gyro_active;
static bool gyro_enabled;
static u32 gyro_rx, gyro_ry;
extern void gyro_sock_stats(long long *msgs, long long *rewrites);
extern void gyro_sock_dump(void);
extern bool gyro_sock_active(void);
extern bool g_wind_unloading;
static struct delayed_work gyro_diag_work;
static bool gyro_diag_work_inited;
static unsigned int gyro_diag_dumps;
static void gyro_diag_tick(struct work_struct *w)
{
	long long sm = 0, sr = 0;
	(void)w;
	if (READ_ONCE(g_wind_unloading))
		return;
	gyro_sock_stats(&sm, &sr);
	pr_info("[wind] gyro-tick: sock_on=%d msgs=%lld rewrites=%lld "
		"x=%08x y=%08x active=%d\n",
		(int)gyro_sock_active(), sm, sr,
		gyro_rx, gyro_ry, (int)gyro_active);
	if (!sr && gyro_diag_dumps < 4) {
		gyro_diag_dumps++;
		gyro_sock_dump();
	}
	if (gyro_active)
		schedule_delayed_work(&gyro_diag_work, 2 * HZ);
}
static u32 gyro_rz_unused;
static struct perf_event * __percpu *gyro_wrp[2];
static struct perf_event *gyro_wrp_single[2];
static bool gyro_wrp_wide[2];
static uint64_t gyro_wrp_addr[2];
static int gyro_wrp_count;
static bool gyro_wrp_ready;
static uint64_t gyro_wrp_pending;
static atomic64_t gyro_wrp_hits = ATOMIC64_INIT(0);
static atomic64_t gyro_writes = ATOMIC64_INIT(0);
static unsigned long gyro_wrp_last_seen;
static unsigned long gyro_diag_next;
static int gyro_wrp_busy_cpu[NR_CPUS];
#define gyro_wrp_busy_now() (gyro_wrp_busy_cpu[raw_smp_processor_id()])
static const char *gyro_lib_used;
static int gyro_mode;
module_param(gyro_mode, int, 0644);
MODULE_PARM_DESC(gyro_mode, "0=自动(默认): 执行断点学一次地址后转 WRP 数据断点; 1=只用执行断点");
static bool gyro_read_mem(struct mm_struct *mm, uintptr_t va, void *buf, size_t size)
{
	(void)mm;
	return wind_copy_from_user_nofault(buf, (void __user *)va, size) == 0;
}
static bool gyro_write_mem(struct mm_struct *mm, uintptr_t va, const void *buf, size_t size)
{
	(void)mm;
	return wind_copy_to_user_nofault((void __user *)va, buf, size) == 0;
}
static int gyro_resolve_symbol(const char *path, unsigned long *out_offset)
{
	struct file *f;
	Elf64_Ehdr ehdr;
	Elf64_Shdr *shdrs = NULL;
	char *shstrtab = NULL, *dynstr = NULL;
	Elf64_Sym *dynsym = NULL;
	unsigned long dynsym_off = 0, dynsym_size = 0;
	unsigned long dynstr_off = 0, dynstr_size = 0, shstr_len = 0;
	loff_t pos;
	int ret = -ENOENT;
	int i;
	f = wind_filp_open(path, O_RDONLY, 0);
	if (IS_ERR(f))
		return PTR_ERR(f);
	pos = 0;
	if (wind_kernel_read(f, &ehdr, sizeof(ehdr), &pos) != sizeof(ehdr))
	{
		ret = -EIO;
		goto out;
	}
	if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
	    ehdr.e_ident[EI_CLASS] != ELFCLASS64)
	{
		ret = -ENOEXEC;
		goto out;
	}
	/* 头字段全部校验过再用, 否则一个残缺/伪造的 .so 就能让下面的
	 * shdrs[e_shstrndx]、shstrtab + sh_name 越界读 -> Oops */
	if (!ehdr.e_shnum || ehdr.e_shstrndx >= ehdr.e_shnum ||
	    ehdr.e_shentsize != sizeof(Elf64_Shdr) ||
	    ehdr.e_shnum > 4096) {
		ret = -ENOEXEC;
		goto out;
	}
	shdrs = kmalloc_array(ehdr.e_shnum, ehdr.e_shentsize, GFP_KERNEL);
	if (!shdrs)
	{
		ret = -ENOMEM;
		goto out;
	}
	pos = ehdr.e_shoff;
	if (wind_kernel_read(f, shdrs, ehdr.e_shnum * ehdr.e_shentsize, &pos) !=
	    (ssize_t)(ehdr.e_shnum * ehdr.e_shentsize))
	{
		ret = -EIO;
		goto out;
	}
	{
		Elf64_Shdr *sh = &shdrs[ehdr.e_shstrndx];
		if (!sh->sh_size || sh->sh_size > (16u << 20)) {
			ret = -ENOEXEC;
			goto out;
		}
		shstr_len = sh->sh_size;
		shstrtab = kmalloc(sh->sh_size, GFP_KERNEL);
		if (!shstrtab)
		{
			ret = -ENOMEM;
			goto out;
		}
		pos = sh->sh_offset;
		if (wind_kernel_read(f, shstrtab, sh->sh_size, &pos) != (ssize_t)sh->sh_size)
		{
			ret = -EIO;
			goto out;
		}
	}
	for (i = 0; i < ehdr.e_shnum; i++)
	{
		const char *name;
		if (shdrs[i].sh_name >= shstr_len)
			continue;
		name = shstrtab + shdrs[i].sh_name;
		if (shdrs[i].sh_type == SHT_DYNSYM)
		{
			dynsym_off = shdrs[i].sh_offset;
			dynsym_size = shdrs[i].sh_size;
		}
		else if (shdrs[i].sh_type == SHT_STRTAB && !strcmp(name, ".dynstr"))
		{
			dynstr_off = shdrs[i].sh_offset;
			dynstr_size = shdrs[i].sh_size;
		}
	}
	if (!dynsym_off || !dynstr_off)
	{
		ret = -ENOENT;
		goto out;
	}
	if (dynstr_size > (16u << 20) || dynsym_size > (16u << 20)) {
		ret = -ENOEXEC;
		goto out;
	}
	dynstr = kmalloc(dynstr_size, GFP_KERNEL);
	dynsym = kmalloc(dynsym_size, GFP_KERNEL);
	if (!dynstr || !dynsym)
	{
		ret = -ENOMEM;
		goto out;
	}
	pos = dynstr_off;
	if (wind_kernel_read(f, dynstr, dynstr_size, &pos) != (ssize_t)dynstr_size)
	{
		ret = -EIO;
		goto out;
	}
	pos = dynsym_off;
	if (wind_kernel_read(f, dynsym, dynsym_size, &pos) != (ssize_t)dynsym_size)
	{
		ret = -EIO;
		goto out;
	}
	for (i = 0; i < (int)(dynsym_size / sizeof(Elf64_Sym)); i++)
	{
		const char *name;
		if (dynsym[i].st_name >= dynstr_size)
			continue;
		name = dynstr + dynsym[i].st_name;
		if (!strcmp(name, GYRO_SENDOBJECTS_SYM))
		{
			*out_offset = (unsigned long)dynsym[i].st_value;
			ret = 0;
			break;
		}
	}
out:
	kfree(dynsym);
	kfree(dynstr);
	kfree(shstrtab);
	kfree(shdrs);
	filp_close(f, NULL);
	return ret;
}
static unsigned long gyro_find_module_base(struct task_struct *task, const char *name)
{
	struct mm_struct *mm;
	unsigned long base = 0;
#if KH_HAVE_VMA_ITER
	struct vma_iterator vmi;
#endif
	struct vm_area_struct *vma;
	mm = kh_get_task_mm(task);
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
		if (vma->vm_file)
		{
			char buf[256];
			char *p = wind_file_path(vma->vm_file, buf, sizeof(buf) - 1);
			if (!IS_ERR(p) && !strcmp(kbasename(p), name))
			{
				base = vma->vm_start -
				       (unsigned long)(vma->vm_pgoff << PAGE_SHIFT);
				break;
			}
		}
	}
	kh_mmap_read_unlock(mm);
	wind_mmput(mm);
	return base;
}
static struct task_struct *gyro_get_task(void);
static void gyro_wrp_handler(struct perf_event *bp, struct perf_sample_data *data,
			     struct pt_regs *regs)
{
	struct mm_struct *mm;
	u32 v[2];
	(void)bp;
	(void)data;
	if (!READ_ONCE(gyro_active) || !READ_ONCE(gyro_enabled))
		return;
	if (!gyro_global && gyro_pid && current->tgid != gyro_pid)
		return;
	if (!user_mode(regs))
		return;
	if (gyro_wrp_busy_now())
		return;
	mm = current->mm;
	if (!mm)
		return;
	atomic64_inc(&gyro_wrp_hits);
	gyro_wrp_last_seen = jiffies;
	v[0] = gyro_rx;
	v[1] = gyro_ry;
	gyro_wrp_busy_now()++;
	if (gyro_write_mem(mm, (uintptr_t)gyro_wrp_addr[0], v, sizeof(v)))
		atomic64_inc(&gyro_writes);
	gyro_wrp_busy_now()--;
	if (atomic64_read(&gyro_wrp_hits) <= 3)
		printk(KERN_INFO "gyro-wrp: hit #%lld addr=%llx x=%08x y=%08x\n",
		       (long long)atomic64_read(&gyro_wrp_hits),
		       (unsigned long long)gyro_wrp_addr[0], gyro_rx, gyro_ry);
}
static int gyro_wrp_arm_one(int idx, struct task_struct *task)
{
	struct perf_event_attr attr;
	struct perf_event *ev = NULL;
	struct perf_event * __percpu *wev = NULL;
	bool wide;
	hw_breakpoint_init(&attr);
	attr.bp_addr = gyro_wrp_addr[idx];
	attr.bp_len = HW_BREAKPOINT_LEN_8;
	attr.bp_type = HW_BREAKPOINT_W;
	attr.exclude_kernel = 1;
	attr.exclude_hv = 1;
	attr.exclude_user = 0;
	ev = wind_register_user_hw_breakpoint(&attr, gyro_wrp_handler, NULL, task);
	if (IS_ERR(ev) && PTR_ERR(ev) == -EOPNOTSUPP) {
		wide = true;
		wev = wind_register_wide_hw_breakpoint(&attr, gyro_wrp_handler,
						       NULL);
		if (IS_ERR(wev)) {
			printk(KERN_ERR "gyro-wrp: 观察点注册失败 %ld\n",
			       PTR_ERR(wev));
			return (int)PTR_ERR(wev);
		}
	} else {
		if (IS_ERR(ev)) {
			printk(KERN_ERR "gyro-wrp: 观察点注册失败 %ld\n",
			       PTR_ERR(ev));
			return (int)PTR_ERR(ev);
		}
		wide = false;
	}
	gyro_wrp[idx] = wide ? wev : NULL;
	gyro_wrp_single[idx] = wide ? NULL : ev;
	gyro_wrp_wide[idx] = wide;
	printk(KERN_INFO "gyro-wrp: 观察点 %d armed addr=%llx len=8 wide=%d\n",
	       idx, (unsigned long long)gyro_wrp_addr[idx], (int)wide);
	return 0;
}
static void gyro_wrp_disarm_all(void)
{
	int i;
	for (i = 0; i < 2; i++)
	{
		if (gyro_wrp[i])
		{
			wind_unregister_wide_hw_breakpoint(gyro_wrp[i]);
			gyro_wrp[i] = NULL;
		}
		if (gyro_wrp_single[i])
		{
			wind_unregister_hw_breakpoint(gyro_wrp_single[i]);
			gyro_wrp_single[i] = NULL;
		}
	}
	gyro_wrp_count = 0;
	gyro_wrp_ready = false;
}
static void gyro_learn(uintptr_t event_va)
{
	gyro_wrp_pending = (uint64_t)(event_va + SENSOR_EVENT_DATA_OFF);
}
static void gyro_try_switch(void)
{
	struct task_struct *task;
	int ret;
	if (!gyro_wrp_pending || gyro_wrp_ready || gyro_mode == 1)
		return;
	task = gyro_get_task();
	if (!task)
		return;
	gyro_wrp_addr[0] = gyro_wrp_pending;
	ret = gyro_wrp_arm_one(0, task);
	if (ret)
	{
		printk(KERN_WARNING "gyro: 转 WRP 失败(%d), 继续用执行断点\n", ret);
		gyro_wrp_pending = 0;
		put_task_struct(task);
		return;
	}
	put_task_struct(task);
	gyro_wrp_count = 1;
	gyro_wrp_ready = true;
	gyro_wrp_last_seen = jiffies;
	if (gyro_bp)
	{
		wind_unregister_wide_hw_breakpoint(gyro_bp);
		gyro_bp = NULL;
	}
	if (gyro_single_bp)
	{
		wind_unregister_hw_breakpoint(gyro_single_bp);
		gyro_single_bp = NULL;
	}
	gyro_mode = 2;
	printk(KERN_INFO "gyro: 已转为 WRP 数据断点 addr=%llx, "
			 "system_server 里不再有执行断点 (代码/BRP 全干净)\n",
	       (unsigned long long)gyro_wrp_addr[0]);
}
static void gyro_breakpoint_handler(struct perf_event *bp,
				    struct perf_sample_data *data,
				    struct pt_regs *regs)
{
	struct mm_struct *mm;
	unsigned long events, count, stride;
	unsigned int i;
	int type_off, pass;
	(void)bp;
	(void)data;
	if (!READ_ONCE(gyro_active) || !READ_ONCE(gyro_enabled))
		return;
	if (!gyro_global && gyro_pid && current->tgid != gyro_pid)
		return;
	atomic64_inc(&gyro_hits);
	mm = current->mm;
	if (!mm)
		return;
#if defined(CONFIG_ARM64)
	events = regs->regs[1];
	count = regs->regs[2];
	stride = regs->regs[3];
#elif defined(CONFIG_X86_64)
	events = regs->rsi;
	count = regs->rdx;
	stride = regs->rcx;
#else
	return;
#endif
	if (!events || !count || count > GYRO_MAX_EVENTS)
		return;
	if (stride < 0x20 || stride > 0x400)
		stride = SENSOR_EVENT_SIZE;
	if (atomic64_read(&gyro_hits) <= 5)
		printk(KERN_INFO "gyro: hit #%lld pc=%lx events=%lx count=%lu stride=%lu tgid=%d\n",
		       (long long)atomic64_read(&gyro_hits),
		       (unsigned long)instruction_pointer(regs),
		       events, count, stride, (int)current->tgid);
	for (pass = 0; pass < 2; pass++)
	{
		type_off = pass ? SENSOR_EVENT_TYPE_OFF_NDK : SENSOR_EVENT_TYPE_OFF;
		for (i = 0; i < count; i++)
		{
			uintptr_t ev = events + (uintptr_t)i * stride;
			int32_t type;
			u32 v[2];
			if (!gyro_read_mem(mm, ev + type_off, &type, sizeof(type)))
				continue;
			if (type != SENSOR_TYPE_GYROSCOPE &&
			    type != SENSOR_TYPE_GYRO_UNCAL)
				continue;
			v[0] = gyro_rx;
			v[1] = gyro_ry;
			if (gyro_write_mem(mm, ev + SENSOR_EVENT_DATA_OFF, v, sizeof(v)))
				atomic64_inc(&gyro_writes);
			if (!gyro_wrp_pending && !gyro_wrp_ready)
				gyro_learn(ev);
			break;
		}
		if (i < count)
			break;
	}
}
static struct task_struct *gyro_get_task(void)
{
	struct pid *pid_struct;
	struct task_struct *task;
	if (!gyro_pid)
		return NULL;
	pid_struct = find_get_pid(gyro_pid);
	if (!pid_struct)
		return NULL;
	rcu_read_lock();
	task = pid_task(pid_struct, PIDTYPE_PID);
	if (task)
		get_task_struct(task);
	rcu_read_unlock();
	put_pid(pid_struct);
	return task;
}
static int __maybe_unused gyro_bind(struct task_struct *task)
{
	unsigned long offset = 0, base = 0;
	struct perf_event_attr attr;
	int ret, i;
	base = 0;
	offset = 0;
	for (i = 0; i < GYRO_LIB_COUNT; i++)
	{
		unsigned long off = 0, b;
		if (gyro_resolve_symbol(gyro_libs[i].path, &off) != 0)
			continue;
		b = gyro_find_module_base(task, gyro_libs[i].name);
		if (!b)
			continue;
		base = b;
		offset = off;
		gyro_lib_used = gyro_libs[i].name;
		break;
	}
	if (!base)
	{
		printk(KERN_ERR "gyro: %s 在候选库里都没找到 (libui/libsensor/"
		       "libsensorservice/libgui): hook 必须装在真正执行 "
		       "BitTube::sendObjects 的进程 (system_server)\n",
		       GYRO_SENDOBJECTS_SYM);
		return -ENOENT;
	}
	printk(KERN_INFO "gyro: 命中 %s off=0x%lx base=0x%lx\n",
	       gyro_lib_used, offset, base);
	gyro_addr = base + offset;
	printk(KERN_INFO "gyro: base=0x%lx off=0x%lx addr=0x%lx\n",
	       base, offset, gyro_addr);
	hw_breakpoint_init(&attr);
	attr.bp_addr = gyro_addr;
#if defined(CONFIG_ARM64)
	attr.bp_len = HW_BREAKPOINT_LEN_4;
#else
	attr.bp_len = HW_BREAKPOINT_LEN_1;
#endif
	attr.bp_type = HW_BREAKPOINT_X;
	attr.exclude_kernel = 1;
	attr.exclude_hv = 1;
	attr.exclude_user = 0;
	gyro_bp_wide = true;
	gyro_bp = wind_register_wide_hw_breakpoint(&attr, gyro_breakpoint_handler, NULL);
	if (IS_ERR(gyro_bp) && PTR_ERR(gyro_bp) == -EOPNOTSUPP)
	{
		gyro_bp_wide = false;
		gyro_bp = NULL;
		gyro_single_bp = wind_register_user_hw_breakpoint(
			&attr, gyro_breakpoint_handler, NULL, task);
		if (IS_ERR(gyro_single_bp))
		{
			ret = PTR_ERR(gyro_single_bp);
			gyro_single_bp = NULL;
			printk(KERN_ERR "gyro: single-task bp register failed %d\n", ret);
			return ret;
		}
		printk(KERN_WARNING "gyro: wide bp 不可用, 退回单任务断点 (可能零命中)\n");
		return 0;
	}
	if (IS_ERR(gyro_bp))
	{
		ret = PTR_ERR(gyro_bp);
		gyro_bp = NULL;
		printk(KERN_ERR "gyro: wide breakpoint register failed %d\n", ret);
		return ret;
	}
	printk(KERN_INFO "gyro: wide bp armed addr=0x%lx tgid=%d\n", gyro_addr, gyro_pid);
	return 0;
}
bool g_wind_gyro_enable = true;
module_param_named(wind_gyro, g_wind_gyro_enable, bool, 0444);
MODULE_PARM_DESC(wind_gyro, "陀螺仪改写通道, 1=开(默认, Paradise 同路 socket 改写)");
int gyro_install(pid_t pid)
{
	int ret;
	if (!g_wind_gyro_enable || !windcfg_gyro_on())
	{
		printk(KERN_INFO "gyro: 通道已关闭 (wind_gyro=%d gyro=%d)\n",
		       (int)g_wind_gyro_enable, (int)windcfg_gyro_on());
		return -EOPNOTSUPP;
	}
	if (gyro_active)
		return -EBUSY;
	if (pid <= 0)
	{
		printk(KERN_ERR "gyro: 需要显式传入 system_server 的 pid (不是游戏 pid)\n");
		return -EINVAL;
	}
	gyro_pid = pid;
	gyro_global = true;
	ret = gyro_sock_install(pid);
	if (ret == 0) {
		gyro_active = true;
		printk(KERN_INFO "gyro: socket 路线已启用 tgid=%d\n", pid);
		gyro_diag_dumps = 0;
		INIT_DELAYED_WORK(&gyro_diag_work, gyro_diag_tick);
		gyro_diag_work_inited = true;
		schedule_delayed_work(&gyro_diag_work, 2 * HZ);
		return 0;
	}
	printk(KERN_ERR "gyro: socket 路线失败 %d, 不再回落到执行断点\n", ret);
	gyro_pid = 0;
	return ret;
}
void gyro_remove(void)
{
	if (gyro_diag_work_inited) {
		cancel_delayed_work_sync(&gyro_diag_work);
		gyro_diag_work_inited = false;
	}
	gyro_sock_remove();
	if (gyro_bp)
	{
		wind_unregister_wide_hw_breakpoint(gyro_bp);
		gyro_bp = NULL;
	}
	if (gyro_single_bp)
	{
		wind_unregister_hw_breakpoint(gyro_single_bp);
		gyro_single_bp = NULL;
	}
	gyro_wrp_disarm_all();
	gyro_wrp_pending = 0;
	gyro_bp_wide = true;
	gyro_active = false;
	WRITE_ONCE(gyro_enabled, false);
	gyro_pid = 0;
	gyro_addr = 0;
	gyro_mode = 0;
	printk(KERN_INFO "gyro: unregistered\n");
}
bool gyro_holds_breakpoints(void)
{
	return gyro_active && (gyro_bp || gyro_single_bp || gyro_wrp_ready ||
			       gyro_wrp[0] || gyro_wrp_single[0]);
}
EXPORT_SYMBOL(gyro_holds_breakpoints);
void gyro_set_velocity(u32 rx, u32 ry, u32 rz)
{
	struct task_struct *task;
	if (gyro_sock_active())
		gyro_sock_set(rx, ry);
	gyro_rx = rx;
	gyro_ry = ry;
	gyro_rz_unused = rz;
	if (time_after(jiffies, gyro_diag_next)) {
		long long sm = 0, sr = 0;
		gyro_diag_next = jiffies + 2 * HZ;
		gyro_sock_stats(&sm, &sr);
		printk(KERN_INFO "gyro-diag: sock_active=%d sock_msgs=%lld sock_rewrites=%lld "
				 "mode=%d pending=%llx ready=%d bp=%d "
				 "single=%d wrp=%d exec_hits=%lld wrp_hits=%lld writes=%lld\n",
			       (int)gyro_sock_active(), sm, sr,
				       gyro_mode, (unsigned long long)gyro_wrp_pending,
		       gyro_wrp_ready ? 1 : 0, gyro_bp ? 1 : 0,
		       gyro_single_bp ? 1 : 0, gyro_wrp[0] ? 1 : 0,
		       (long long)atomic64_read(&gyro_hits),
		       (long long)atomic64_read(&gyro_wrp_hits),
		       (long long)atomic64_read(&gyro_writes));
	}
	task = gyro_get_task();
	if (!task)
		return;
	if (gyro_wrp_pending && !gyro_wrp_ready)
		gyro_try_switch();
	if (gyro_wrp_ready && gyro_mode == 2 &&
	    time_after(jiffies, gyro_wrp_last_seen + 3 * HZ))
	{
		printk(KERN_INFO "gyro: 观察点 3 秒无命中, 重新学习事件缓冲地址\n");
		gyro_wrp_disarm_all();
		gyro_wrp_pending = 0;
		gyro_mode = 0;
		if (!gyro_bp && !gyro_single_bp)
			gyro_bind(task);
	}
	put_task_struct(task);
}
void gyro_set_enabled(bool enabled)
{
	WRITE_ONCE(gyro_enabled, enabled);
	gyro_sock_set_enabled(enabled);
}
int gyro_stop(void)
{
	if (!gyro_active)
		return -ENODEV;
	gyro_set_enabled(false);
	printk(KERN_INFO "gyro: stopped (hook kept)\n");
	return 0;
}
int gyro_resume(void)
{
	struct task_struct *task;
	int ret;
	if (!gyro_active)
		return -ENODEV;
	if (READ_ONCE(gyro_enabled))
		return 0;
	task = gyro_get_task();
	if (!task)
		return -ESRCH;
	if (!gyro_bp && !gyro_single_bp && !gyro_wrp_ready)
	{
		ret = gyro_bind(task);
		if (ret) {
			put_task_struct(task);
			return ret;
		}
	}
	if (gyro_wrp_ready)
		gyro_wrp_last_seen = jiffies;
	put_task_struct(task);
	gyro_set_enabled(true);
	printk(KERN_INFO "gyro: resumed (pid=%d addr=0x%lx)\n", gyro_pid, gyro_addr);
	return 0;
}
