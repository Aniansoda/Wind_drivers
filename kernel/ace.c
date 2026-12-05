#include <linux/module.h>

/* 由 entry.c 定义: 卸载中标志 */
extern bool g_wind_unloading;
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/kprobes.h>
#include <linux/smp.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/percpu.h>
#include <linux/mm.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/seq_file.h>
#include <linux/pid.h>
#include <linux/list.h>
#include <linux/ptrace.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/proc_fs.h>

#include "ace.h"
#include "compat.h"
#include "comm.h"
#include "sym.h"

#define ACE_PFX "[wind-ace] "

static uint32_t g_ace_tgid;
/* 单项开关位掩码定义统一由 comm.h 提供 (ACE_F_MAPS..ACE_F_SMAPS, ACE_F_MASK)。
 * 这里不再重复定义 ACE_F_MASK, 避免与 comm.h 的 0x3FFu 冲突。 */

static u32 g_ace_feat = ACE_F_MASK;
static int ace_verbose;

static inline bool ace_feat(u32 bit)
{
	return READ_ONCE(g_ace_feat) & bit;
}

#define ACE_LOG(fmt, ...)						\
	do {								\
		if (READ_ONCE(ace_verbose))				\
			pr_info(ACE_PFX fmt, ##__VA_ARGS__);		\
	} while (0)
static atomic64_t g_ace_maps_drop;
static atomic64_t g_ace_mod_drop;
static atomic64_t g_ace_ksym_drop;
static atomic64_t g_ace_tp_hide;
static atomic64_t g_ace_fs_drop;
static atomic64_t g_ace_comm_drop;
static atomic64_t g_ace_port_drop;
static atomic64_t g_ace_smaps_drop;
static atomic64_t g_ace_fd_drop;
static atomic64_t g_ace_prop_hit;

static const char *const ace_deny[] = {
	"libwind", "wind.ko", "keep.sh", "libkeep",
	"gadget", "libfrida", "frida-agent", "substrate",
	"xposed", "lsposed", "riru", "zygisk",
	"dobby", "shadowhook", "whale", "sandhook",
	"libmem", "gameguardian",
};

/* fs 层用全路径前缀匹配: "su" 这类短词做 strstr 会误伤 status/issue 等 */
static const char *const ace_path_deny[] = {
	"/system/bin/su", "/system/xbin/su", "/sbin/su",
	"/su/bin/su", "/debug_ramdisk/su", "/data/local/tmp/su",
	"/data/adb/magisk", "/data/adb/ksu", "/data/adb/ap",
	"/data/adb/modules", "/sbin/magisk", "/cache/magisk",
	"/system/app/Superuser.apk", "/system/bin/frida-server",
	"/data/local/tmp/frida-server",
};

static bool ace_fs_deny(const char *p)
{
	int i;

	for (i = 0; i < (int)ARRAY_SIZE(ace_path_deny); ++i) {
		size_t n = strlen(ace_path_deny[i]);

		if (strncmp(p, ace_path_deny[i], n) == 0)
			return true;
	}
	return false;
}

static bool ace_deny_name(const char *p)
{
	int i;

	if (!p || !*p)
		return false;
	for (i = 0; i < (int)ARRAY_SIZE(ace_deny); ++i)
		if (strstr(p, ace_deny[i]))
			return true;
	return false;
}

static inline bool ace_is_target(pid_t tgid)
{
	uint32_t t = READ_ONCE(g_ace_tgid);

	return t && tgid > 0 && (uint32_t)tgid == t;
}

static inline bool ace_cur_is_target(void)
{
	return ace_is_target(current->tgid);
}

/* ---- B1/B2/B3: /proc/<pid>/maps 行级过滤 ---- */

static noinline int ace_maps_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct vm_area_struct *vma = (struct vm_area_struct *)regs->regs[1];
	char *buf, *p;
	bool deny;

	(void)kp;
	/* 模块正在卸载: 立刻退出, 不要碰到即将被释放的状态 */
	if (READ_ONCE(g_wind_unloading))
		return 0;
	if (!vma)
		return 0;
	if (!vma->vm_file)
		return 0;
	if (!ace_feat(ACE_F_MAPS))
		return 0;
	if (!ace_cur_is_target())
		return 0;
	buf = kmalloc(PATH_MAX, GFP_ATOMIC);
	if (!buf)
		return 0;
	p = d_path(&vma->vm_file->f_path, buf, PATH_MAX);
	deny = !IS_ERR(p) && ace_deny_name(p);
	kfree(buf);
	if (!deny)
		return 0;
	atomic64_inc(&g_ace_maps_drop);
	regs->pc = regs->regs[30];
	return 1;
}

static struct kprobe ace_maps_kp = {
	.symbol_name = "show_map_vma",
	.pre_handler = ace_maps_pre,
};

/* ---- D1: /proc/modules 行级过滤 ---- */

static noinline int ace_mods_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct module *mod = (struct module *)regs->regs[1];

	(void)kp;
	/* 模块正在卸载: 立刻退出, 不要碰到即将被释放的状态 */
	if (READ_ONCE(g_wind_unloading))
		return 0;
	if (!mod || !mod->name[0])
		return 0;
	if (!ace_feat(ACE_F_MODS))
		return 0;
	if (!ace_cur_is_target())
		return 0;
	if (!ace_deny_name(mod->name))
		return 0;
	atomic64_inc(&g_ace_mod_drop);
	regs->pc = regs->regs[30];
	return 1;
}

static struct kprobe ace_mods_kp = {
	.symbol_name = "m_show",
	.pre_handler = ace_mods_pre,
};

/* ---- D2: /proc/kallsyms 符号名清除 ----
 * kallsyms_expand_symbol(off, result[, maxlen]) 的 result 是输出缓冲,
 * 在 kretprobe 里清空即可让该行显示为空名。
 * 权衡: 空名行比留 wind_* 安全, 逐行解析 kallsyms 的代价 ACE 通常不付。
 */

/*
 * kallsyms_expand_symbol(off, result, maxlen)
 *   x0=off  x1=result  x2=maxlen
 * 返回 handler 运行时 x1 早已不是入参，旧代码直接拿 regs->regs[1] 当
 * 字符串指针再写 r[0]='\0'，等于往随机内核地址写 0。必须在 entry
 * handler 里把 result 存进 ri->data。
 */
struct ace_ksym_arg {
	char *name;
};

static noinline int ace_ksym_entry(struct kretprobe_instance *ri,
				   struct pt_regs *regs)
{
	struct ace_ksym_arg *a = (struct ace_ksym_arg *)ri->data;

	a->name = (char *)regs->regs[1];
	return 0;
}

static noinline int ace_ksym_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct ace_ksym_arg *a = (struct ace_ksym_arg *)ri->data;
	char *r = a->name;

	(void)regs;
	if (!READ_ONCE(g_ace_tgid))
		return 0;
	if (!ace_feat(ACE_F_KSYM))
		return 0;
	/* 只接受内核地址，防 entry 阶段拿到脏参数 */
	if (!r || (unsigned long)r < TASK_SIZE)
		return 0;
	if (!*r)
		return 0;
	if (!ace_deny_name(r))
		return 0;
	r[0] = '\0';
	atomic64_inc(&g_ace_ksym_drop);
	return 0;
}

static struct kretprobe ace_ksym_krp = {
	.kp.symbol_name = "kallsyms_expand_symbol",
	.entry_handler = ace_ksym_entry,
	.handler = ace_ksym_ret,
	.data_size = sizeof(struct ace_ksym_arg),
	.maxactive = 32,
};

/* ---- C1: TracerPid 清零 ----
 * proc_pid_status 的 task 参数在 5.10~6.18 都是第 4 个 (regs[3])。
 * pre 清 task->ptrace, kretprobe 恢复; 保存到 per-CPU 避免并发串台。
 */

struct ace_tp_slot {
	struct task_struct *task;
	unsigned int ptrace;
};

/* 不用模块 per-cpu: 模块的 .data..percpu 段要在装载时单独分配,
 * Android GKI 上这一步经常直接失败 (wind: Could not allocate 72 bytes
 * percpu data -> insmod rc=1), 整个驱动装不上。
 * 改成 NR_CPUS 大小的普通数组 + 原始 CPU 号索引, 语义一样, 不占 per-cpu 段。 */
static struct ace_tp_slot ace_tp_slots[NR_CPUS];
#define ace_slot() (&ace_tp_slots[raw_smp_processor_id()])

static noinline int ace_status_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct task_struct *task = (struct task_struct *)regs->regs[3];
	struct ace_tp_slot *s = ace_slot();

	(void)kp;
	/* 模块正在卸载: 立刻退出, 不要碰到即将被释放的状态 */
	if (READ_ONCE(g_wind_unloading))
		return 0;
	s->task = NULL;
	if (!task)
		return 0;
	if (!ace_feat(ACE_F_TRACERP))
		return 0;
	if (!ace_is_target(task->tgid))
		return 0;
	if (!task->ptrace)
		return 0;
	s->task = task;
	s->ptrace = task->ptrace;
	task->ptrace = 0;
	atomic64_inc(&g_ace_tp_hide);
	return 0;
}

static noinline int ace_status_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct ace_tp_slot *s = ace_slot();

	(void)ri;
	(void)regs;
	if (!s->task)
		return 0;
	s->task->ptrace = s->ptrace;
	s->task = NULL;
	return 0;
}

static struct kprobe ace_status_kp = {
	.symbol_name = "proc_pid_status",
	.pre_handler = ace_status_pre,
};

static struct kretprobe ace_status_krp = {
	.kp.symbol_name = "proc_pid_status",
	.handler = ace_status_ret,
	.maxactive = 32,
};


/* ---- E1/E2/E3: 路径类 syscall 过滤 ----
 * 三个入口都只做一件事: 把原来的用户态路径指针置 NULL,
 * 让 getname_flags 直接返回 -EFAULT。不改内核栈, 不改返回值寄存器,
 * 不依赖 prologue 是否已压栈, 所以不会崩。
 * 覆盖: open/openat -> do_sys_openat2; access/faccessat -> do_faccessat;
 *       stat/lstat/newfstatat -> vfs_statx
 */

static noinline bool ace_fs_hit(const struct pt_regs *regs)
{
	char __user *p;
	bool hit;

	if (!ace_feat(ACE_F_FS))
		return false;
	if (!ace_cur_is_target())
		return false;
	p = (char __user *)regs->regs[1];
	if (!p)
		return false;
	/* 只读前 128 字节, 避免用户给超长路径时白跑 */
	{
		char buf[128];
		long n = strncpy_from_user(buf, p, sizeof(buf) - 1);

		if (n <= 0)
			return false;
		buf[n] = '\0';
		hit = ace_fs_deny(buf);
	}
	return hit;
}

static noinline int ace_open_pre(struct kprobe *kp, struct pt_regs *regs)
{
	/* 模块正在卸载: 立刻退出, 不要碰到即将被释放的状态 */
	if (READ_ONCE(g_wind_unloading))
		return 0;
	(void)kp;
	if (!ace_fs_hit(regs))
		return 0;

	regs->regs[1] = 0;
	atomic64_inc(&g_ace_fs_drop);
	return 0;
}

static noinline int ace_faccess_pre(struct kprobe *kp, struct pt_regs *regs)
{
	/* 模块正在卸载: 立刻退出, 不要碰到即将被释放的状态 */
	if (READ_ONCE(g_wind_unloading))
		return 0;
	(void)kp;
	if (!ace_fs_hit(regs))
		return 0;

	regs->regs[1] = 0;
	atomic64_inc(&g_ace_fs_drop);
	return 0;
}

static noinline int ace_statx_pre(struct kprobe *kp, struct pt_regs *regs)
{
	/* 模块正在卸载: 立刻退出, 不要碰到即将被释放的状态 */
	if (READ_ONCE(g_wind_unloading))
		return 0;
	(void)kp;
	if (!ace_fs_hit(regs))
		return 0;

	regs->regs[1] = 0;
	atomic64_inc(&g_ace_fs_drop);
	return 0;
}

static struct kprobe ace_open_kp = {
	.symbol_name = "do_sys_openat2",
	.pre_handler = ace_open_pre,
};

static struct kprobe ace_faccess_kp = {
	.symbol_name = "do_faccessat",
	.pre_handler = ace_faccess_pre,
};

static struct kprobe ace_statx_kp = {
	.symbol_name = "vfs_statx",
	.pre_handler = ace_statx_pre,
};


/* ---- 新增: /proc/<pid>/smaps 行级过滤 ----
 * 与 maps 同一套判据, 但走 show_smap。smaps 比 maps 多 Rss/Pss/Shared_Dirty,
 * 能识别共享内存注入和 mprotect 改过的匿名可执行段, 必须单独拦。
 */

static noinline int ace_smaps_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct vm_area_struct *vma = (struct vm_area_struct *)regs->regs[1];
	char *buf, *p;
	bool deny;

	(void)kp;
	/* 模块正在卸载: 立刻退出, 不要碰到即将被释放的状态 */
	if (READ_ONCE(g_wind_unloading))
		return 0;
	if (!vma)
		return 0;
	if (!vma->vm_file)
		return 0;
	if (!ace_feat(ACE_F_SMAPS))
		return 0;
	if (!ace_cur_is_target())
		return 0;
	buf = kmalloc(PATH_MAX, GFP_ATOMIC);
	if (!buf)
		return 0;
	p = d_path(&vma->vm_file->f_path, buf, PATH_MAX);
	deny = !IS_ERR(p) && ace_deny_name(p);
	kfree(buf);
	if (!deny)
		return 0;
	atomic64_inc(&g_ace_smaps_drop);
	regs->pc = regs->regs[30];
	return 1;
}

static struct kprobe ace_smaps_kp = {
	.symbol_name = "show_smap",
	.pre_handler = ace_smaps_pre,
};

/* ---- 新增: /proc/<pid>/fd 目录枚举阻断 ----
 * 6.6 没有可挂的 proc_fd_readdir, 改在 open 入口拦目标进程对 任意/fd 目录的
 * 打开请求: 路径指针置 NULL 让 getname_flags 返回 -EFAULT。
 * 只匹配以 /fd 结尾的目录本身, 不误伤 fdinfo 和具体 fd 节点。
 */

static noinline bool ace_fd_dir_hit(const struct pt_regs *regs)
{
	char buf[128];
	long n;
	char *s;

	if (!ace_feat(ACE_F_FD))
		return false;
	if (!ace_cur_is_target())
		return false;
	n = strncpy_from_user(buf, (const char __user *)regs->regs[1],
			      sizeof(buf) - 1);
	if (n <= 0)
		return false;
	buf[n] = '\0';
	if (strncmp(buf, "/proc/", 6) != 0)
		return false;
	s = strstr(buf, "/fd");
	if (!s || s[3] != '\0')
		return false;
	return true;
}

static noinline int ace_fd_pre(struct kprobe *kp, struct pt_regs *regs)
{
	/* 模块正在卸载: 立刻退出, 不要碰到即将被释放的状态 */
	if (READ_ONCE(g_wind_unloading))
		return 0;
	(void)kp;
	if (!ace_fd_dir_hit(regs))
		return 0;
	regs->regs[1] = 0;
	atomic64_inc(&g_ace_fd_drop);
	return 0;
}

static struct kprobe ace_fd_kp = {
	.symbol_name = "do_sys_openat2",
	.pre_handler = ace_fd_pre,
};

/* ---- 新增: /dev/__properties__ 共享映射识别 ----
 * 属性区是 rw-s 共享映射, 不走 vfs_read, 只能挂 mmap_region。
 * 本版只识别计数, 不改映射内容: 改页内容要页级 patch, 先量化 ACE 映射几块。
 */

static noinline int ace_prop_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct file *file = (struct file *)regs->regs[0];
	char *buf, *p;
	bool hit;

	(void)kp;
	/* 模块正在卸载: 立刻退出, 不要碰到即将被释放的状态 */
	if (READ_ONCE(g_wind_unloading))
		return 0;
	if (!file)
		return 0;
	if (!ace_feat(ACE_F_PROP))
		return 0;
	if (!ace_cur_is_target())
		return 0;
	buf = kmalloc(PATH_MAX, GFP_ATOMIC);
	if (!buf)
		return 0;
	p = d_path(&file->f_path, buf, PATH_MAX);
	hit = !IS_ERR(p) && strstr(p, "/dev/__properties__/") != NULL;
	kfree(buf);
	if (!hit)
		return 0;
	atomic64_inc(&g_ace_prop_hit);
	return 0;
}

static struct kprobe ace_prop_kp = {
	.symbol_name = "mmap_region",
	.pre_handler = ace_prop_pre,
};


/* ---- A3: 线程名过滤 ----
 * /proc/<pid>/task/<tid>/comm 由 proc_task_name 输出, 命中则跳过整行。
 */

static const char *const ace_comm_deny[] = {
	"gum-js-loop", "gmain", "gdbus", "pool-frida", "frida",
	"gadget", "xposed", "substrate", "riru", "zygisk",
};

static bool ace_comm_hit(const char *comm)
{
	int i;

	if (!comm || !*comm)
		return false;
	for (i = 0; i < (int)ARRAY_SIZE(ace_comm_deny); ++i)
		if (strstr(comm, ace_comm_deny[i]))
			return true;
	return false;
}

static noinline int ace_comm_pre(struct kprobe *kp, struct pt_regs *regs)
{
	/*
	 * proc_task_name(struct seq_file *m, struct task_struct *p, bool escape)
	 *   x0=m  x1=p  x2=escape
	 * 旧代码取 regs[3]（未定义值）当 task 指针，目标读 /proc/<pid>/comm
	 * 就会解引用随机地址 -> oops。
	 */
	struct task_struct *task = (struct task_struct *)regs->regs[1];

	(void)kp;
	/* 模块正在卸载: 立刻退出, 不要碰到即将被释放的状态 */
	if (READ_ONCE(g_wind_unloading))
		return 0;
	if (!task || !ace_cur_is_target())
		return 0;
	if (!ace_feat(ACE_F_COMM))
		return 0;
	if (!ace_comm_hit(task->comm))
		return 0;
	atomic64_inc(&g_ace_comm_drop);
	regs->pc = regs->regs[30];
	return 1;
}

static struct kprobe ace_comm_kp = {
	.symbol_name = "proc_task_name",
	.pre_handler = ace_comm_pre,
};

/* ---- G1: 调试端口阻断 ----
 * __sys_connect(fd, sockaddr __user *, addrlen) 第 2 参是用户态 sockaddr。
 * 只读前 8 字节 (family + port + 部分 addr), 命中黑名单端口就把指针置 NULL
 * 让 getname 等价的 copy_from_user 失败返回 -EFAULT, 不改栈不改返回值寄存器。
 */

static const unsigned short ace_deny_port[] = {
	27042, 27043, 23946, 5037, 8000, 8080, 31337,
};

static noinline int ace_connect_pre(struct kprobe *kp, struct pt_regs *regs)
{
	unsigned char buf[8];
	const void __user *sa = (const void __user *)regs->regs[1];
	unsigned short port;
	int i;

	(void)kp;
	/* 模块正在卸载: 立刻退出, 不要碰到即将被释放的状态 */
	if (READ_ONCE(g_wind_unloading))
		return 0;
	if (!sa || !ace_cur_is_target())
		return 0;
	if (!ace_feat(ACE_F_PORT))
		return 0;
	if (copy_from_user(buf, sa, sizeof(buf)))
		return 0;
	if ((buf[0] | (buf[1] << 8)) != 2)
		return 0;
	port = (unsigned short)((buf[2] << 8) | buf[3]);
	for (i = 0; i < (int)ARRAY_SIZE(ace_deny_port); ++i) {
		if (port != ace_deny_port[i])
			continue;
		regs->regs[1] = 0;
		atomic64_inc(&g_ace_port_drop);
		return 0;
	}
	return 0;
}

static struct kprobe ace_connect_kp = {
	.symbol_name = "__sys_connect",
	.pre_handler = ace_connect_pre,
};


/* ---- 一加 inte 节点接管 ----
 * /sys/module/inte 是 built-in (不在 /proc/modules), 不能 rmmod,
 * 三个 /proc 节点由它在初始化时创建。做法:
 *   1) remove_proc_entry 摘掉原节点, 底层完整性检查的回调随之失联
 *   2) 用相同 mode 的 proc_create 重建同名节点, 挂本驱动的 proc_ops
 * 节点仍在(一加系统服务不会因为节点消失告警), 但读永远返回空、
 * 写永远假装成功, inte 的模块表/systbl 检查永不真正执行。
 * 需要"彻底消失"时把 arg 传 1, 只摘不重建。
 */

static ssize_t ace_inte_read(struct file *f, char __user *b, size_t n, loff_t *p)
{
	(void)f;
	(void)b;
	(void)n;
	(void)p;
	return 0;
}

static ssize_t ace_inte_write(struct file *f, const char __user *b, size_t n,
			      loff_t *p)
{
	(void)f;
	(void)b;
	(void)p;
	return (ssize_t)n;
}

#if (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 6, 0))
static const struct proc_ops ace_inte_ops = {
	.proc_read = ace_inte_read,
	.proc_write = ace_inte_write,
};
#else
static const struct file_operations ace_inte_ops = {
	.read = ace_inte_read,
	.write = ace_inte_write,
};
#endif

static const struct {
	const char *name;
	umode_t mode;
} ace_inte_tbl[] = {
	{ "inte_ko",     0664 },
	{ "inte_systbl", 0664 },
	{ "inte_status", 0660 },
};

int ace_inte_takeover(int remove_only)
{
	int i, done = 0;

	for (i = 0; i < (int)ARRAY_SIZE(ace_inte_tbl); ++i) {
		struct proc_dir_entry *pde;

		remove_proc_entry(ace_inte_tbl[i].name, NULL);
		if (remove_only) {
			++done;
			continue;
		}
		pde = proc_create(ace_inte_tbl[i].name,
				  ace_inte_tbl[i].mode, NULL, &ace_inte_ops);
		if (!pde) {
			pr_warn(ACE_PFX "rebuild %s failed\n",
				ace_inte_tbl[i].name);
			continue;
		}
		++done;
	}
	pr_info(ACE_PFX "inte takeover done=%d remove_only=%d\n",
		done, remove_only);
	return done;
}

/* ---- 对外接口 ---- */




int ace_set_pid(uint32_t tgid)
{
	if (!tgid)
		return -EINVAL;
	WRITE_ONCE(g_ace_tgid, tgid);
	ACE_LOG("target tgid=%u\n", tgid);
	return 0;
}

int ace_set_features(u32 mask)
{
	WRITE_ONCE(g_ace_feat, mask & ACE_F_MASK);
	pr_info(ACE_PFX "features=0x%x\n", READ_ONCE(g_ace_feat));
	return 0;
}

u32 ace_get_features(void)
{
	return READ_ONCE(g_ace_feat);
}

int ace_set_verbose(int on)
{
	WRITE_ONCE(ace_verbose, on ? 1 : 0);
	return 0;
}

int ace_clear_pid(void)
{
	WRITE_ONCE(g_ace_tgid, 0);
	return 0;
}

int ace_get_stat(void *uout)
{
	ACE_STAT st;

	if (!uout)
		return -EINVAL;
	memset(&st, 0, sizeof(st));
	st.tgid = READ_ONCE(g_ace_tgid);
	st.features = READ_ONCE(g_ace_feat);
	st.maps_drop = (uint64_t)atomic64_read(&g_ace_maps_drop);
	st.mod_drop = (uint64_t)atomic64_read(&g_ace_mod_drop);
	st.ksym_drop = (uint64_t)atomic64_read(&g_ace_ksym_drop);
	st.tracerp_hide = (uint64_t)atomic64_read(&g_ace_tp_hide);
	st.fs_drop = (uint64_t)atomic64_read(&g_ace_fs_drop);
	st.comm_drop = (uint64_t)atomic64_read(&g_ace_comm_drop);
	st.port_drop = (uint64_t)atomic64_read(&g_ace_port_drop);
	st.smaps_drop = (uint64_t)atomic64_read(&g_ace_smaps_drop);
	st.fd_drop = (uint64_t)atomic64_read(&g_ace_fd_drop);
	st.prop_hit = (uint64_t)atomic64_read(&g_ace_prop_hit);
	memcpy(uout, &st, sizeof(st));
	return 0;
}

/* ---- 包名获取: 读 pid 进程 cmdline argv[0] (过检测用: 精确识别目标包名) ----
 * 优先读 /proc 等效的 argv[0] (完整包名), 失败退回 task->comm (可能 16B 截断)。
 */
int ace_get_pkgname(uint32_t pid, char *buf, size_t len)
{
	struct task_struct *task;
	struct mm_struct *mm;
	unsigned long arg_start, arg_end;
	char *kbuf;
	int ret = 0, n;
	size_t max;

	if (!buf || !len)
		return -EINVAL;
	max = min(len, (size_t)ACE_PKGNAME_MAX);

	rcu_read_lock();
	task = find_task_by_vpid((pid_t)pid);
	if (task)
		get_task_struct(task);
	rcu_read_unlock();
	if (!task)
		return -ESRCH;

	kbuf = kzalloc(max + 1, GFP_KERNEL);
	if (!kbuf) {
		put_task_struct(task);
		return -ENOMEM;
	}

	mm = get_task_mm(task);
	if (mm) {
		mmap_read_lock(mm);
		arg_start = mm->arg_start;
		arg_end = mm->arg_end;
		mmap_read_unlock(mm);
		wind_mmput(mm);

		if (arg_end > arg_start) {
			size_t want = min((size_t)(arg_end - arg_start), max);
			n = access_process_vm(task, arg_start, kbuf, want,
					      FOLL_FORCE);
			if (n > 0)
				kbuf[min((size_t)n, max - 1)] = '\0';
		}
	}

	/* 兜底: argv[0] 读不到时用 comm。直接读 task->comm,
	 * 不走 get_task_comm 宏 (各内核导出版本不一致, 有 __get_task_comm
	 * 未导出的情况)。 */
	if (kbuf[0] == '\0') {
		size_t cl = min(max, (size_t)TASK_COMM_LEN);

		memcpy(kbuf, task->comm, cl);
		kbuf[cl - 1] = '\0';
	}

	memcpy(buf, kbuf, max);
	buf[max - 1] = '\0';

	kfree(kbuf);
	put_task_struct(task);
	return ret;
}

/* ---- 统一设置 (OP_ACE_SET) ----
 * 一次下发 tgid/features/verbose/inte, 带「不变」语义的字段跳过。
 */
int ace_ctrl_set(const void __user *uarg)
{
	ACE_SET_REQUEST req;

	if (!uarg)
		return -EINVAL;
	if (copy_from_user(&req, uarg, sizeof(req)))
		return -EFAULT;

	if (req.tgid) {
		WRITE_ONCE(g_ace_tgid, req.tgid);
		ACE_LOG("target tgid=%u\n", req.tgid);
	}
	if (req.features != 0xFFFFFFFFu) {
		WRITE_ONCE(g_ace_feat, req.features & ACE_F_MASK);
		ACE_LOG("features=0x%x\n", READ_ONCE(g_ace_feat));
	}
	if (req.verbose != 2)
		WRITE_ONCE(ace_verbose, req.verbose ? 1 : 0);
	if (req.inte != 2)
		ace_inte_takeover((int)req.inte);

	return 0;
}

/* ---- 统一查询 (OP_ACE_QUERY) ----
 * 按 cmd 填充 stat / features / pkgname, 原样写回用户结构。
 */
int ace_ctrl_query(void __user *uarg)
{
	ACE_QUERY_REQUEST req;

	if (!uarg)
		return -EINVAL;
	if (copy_from_user(&req, uarg, sizeof(req)))
		return -EFAULT;

	switch (req.cmd) {
	case ACE_QUERY_STAT:
		if (ace_get_stat(&req.stat) != 0)
			return -EINVAL;
		break;
	case ACE_QUERY_FEATURES:
		req.features = ace_get_features();
		break;
	case ACE_QUERY_PKGNAME:
		if (ace_get_pkgname(req.pid, req.pkgname,
				    sizeof(req.pkgname)) != 0)
			req.pkgname[0] = '\0';
		break;
	default:
		return -EINVAL;
	}

	if (copy_to_user(uarg, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}

int ace_init(void)
{
	int r;

	r = register_kprobe(&ace_maps_kp);
	if (r)
		pr_warn(ACE_PFX "show_map_vma probe failed: %d\n", r);
	r = register_kprobe(&ace_mods_kp);
	if (r)
		pr_warn(ACE_PFX "m_show probe failed: %d\n", r);
	r = register_kretprobe(&ace_ksym_krp);
	if (r)
		pr_warn(ACE_PFX "kallsyms_expand_symbol probe failed: %d\n", r);
	r = register_kprobe(&ace_comm_kp);
	if (r)
		pr_warn(ACE_PFX "proc_task_name probe failed: %d\n", r);
	r = register_kprobe(&ace_connect_kp);
	if (r)
		pr_warn(ACE_PFX "__sys_connect probe failed: %d\n", r);
	r = register_kprobe(&ace_open_kp);
	if (r)
		pr_warn(ACE_PFX "do_sys_openat2 probe failed: %d\n", r);
	r = register_kprobe(&ace_faccess_kp);
	if (r)
		pr_warn(ACE_PFX "do_faccessat probe failed: %d\n", r);
	r = register_kprobe(&ace_statx_kp);
	if (r)
		pr_warn(ACE_PFX "vfs_statx probe failed: %d\n", r);
	r = register_kprobe(&ace_status_kp);
	if (r)
		pr_warn(ACE_PFX "proc_pid_status probe failed: %d\n", r);
	r = register_kretprobe(&ace_status_krp);
	if (r)
		pr_warn(ACE_PFX "proc_pid_status retprobe failed: %d\n", r);
	r = register_kprobe(&ace_smaps_kp);
	if (r)
		pr_warn(ACE_PFX "show_smap probe failed: %d\n", r);
	r = register_kprobe(&ace_fd_kp);
	if (r)
		pr_warn(ACE_PFX "do_sys_openat2(fd) probe failed: %d\n", r);
	r = register_kprobe(&ace_prop_kp);
	if (r)
		pr_warn(ACE_PFX "mmap_region probe failed: %d\n", r);
	ACE_LOG("ready\n");
	return 0;
}

void ace_exit(void)
{
	/*
	 * 只 unregister 已注册的探针。transport != 0 (默认 netlink) 时 ace_init()
	 * 从不被调用, 这些 kprobe/kretprobe 的 addr 全是 NULL。
	 * 5.15+ 的 unregister_kretprobes 会无条件 rethook_free(rh)/rph->rp 解引用,
	 * 对未注册的 kretprobe (rh==NULL) 直接 NULL 解引用 → panic → 卸载重启。
	 * 因此每个都加 addr 守卫, 与 kgsl_hook_remove() 一致。
	 */
	if (ace_prop_kp.addr)         unregister_kprobe(&ace_prop_kp);
	if (ace_fd_kp.addr)           unregister_kprobe(&ace_fd_kp);
	if (ace_smaps_kp.addr)        unregister_kprobe(&ace_smaps_kp);
	if (ace_status_krp.kp.addr)   unregister_kretprobe(&ace_status_krp);
	if (ace_connect_kp.addr)      unregister_kprobe(&ace_connect_kp);
	if (ace_comm_kp.addr)         unregister_kprobe(&ace_comm_kp);
	if (ace_statx_kp.addr)        unregister_kprobe(&ace_statx_kp);
	if (ace_faccess_kp.addr)      unregister_kprobe(&ace_faccess_kp);
	if (ace_open_kp.addr)         unregister_kprobe(&ace_open_kp);
	if (ace_status_kp.addr)       unregister_kprobe(&ace_status_kp);
	if (ace_ksym_krp.kp.addr)     unregister_kretprobe(&ace_ksym_krp);
	if (ace_mods_kp.addr)         unregister_kprobe(&ace_mods_kp);
	if (ace_maps_kp.addr)         unregister_kprobe(&ace_maps_kp);
	WRITE_ONCE(g_ace_tgid, 0);
	ACE_LOG("gone\n");
}
