#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/anon_inodes.h>
#include <linux/kprobes.h>
#include <linux/uaccess.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/sched.h>
#include <linux/version.h>
#include <linux/task_work.h>

#include "windanon.h"
#include "windipi.h"
#include "ptedbg.h"
#include "comm.h"
#include "resolve.h"

/*
 * paradise 风格的通道（不再劫持 sys_call_table）：
 *
 *   用户态 syscall(142, 0x7a3b9c4d, 0x2f8e1d6b, 0, &fd)
 *        │
 *        ▼  __arm64_sys_reboot 上的 kprobe（paradise 也是这么做的）
 *   识别两个 magic → 在调用者进程里：
 *        get_unused_fd_flags(O_CLOEXEC)
 *        anon_inode_getfile("wind", &wind_anon_fops, NULL, O_RDWR|O_CLOEXEC)
 *        fd_install(fd, file)
 *        put_user(fd, out)
 *       返回 0 并跳过真正的 reboot
 *
 *   之后所有功能都是 ioctl(fd, WIND_IOC_*, arg)，
 *   命令编码与 paradise 一致：_IOWR(0x57, nr, size)。
 */

static bool g_anon_up;
static struct kprobe g_reboot_kp;
static char g_chan_stage[48] = "boot";

module_param_string(chan_stage, g_chan_stage, sizeof(g_chan_stage), 0444);
MODULE_PARM_DESC(chan_stage, "只读: 初始化阶段标记");

void wind_hook_stage(const char *s)
{
	if (!s)
		return;
	strscpy(g_chan_stage, s, sizeof(g_chan_stage));
	printk(KERN_ERR "wind: stage=%s\n", s);
}

const char *wind_hook_engine(void)
{
	return "anon";
}

int wind_hook_state(void)
{
	return READ_ONCE(g_anon_up) ? 1 : 0;
}

/* ---------------- file_operations ---------------- */

static int wind_anon_open(struct inode *inode, struct file *file)
{
	return 0;
}

static int wind_anon_release(struct inode *inode, struct file *file)
{
	return 0;
}

static long wind_anon_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;
	int r;

	switch (cmd) {
	case WIND_IOC_IPI_SESSION: {
		struct wind_ipi_req q;

		if (copy_from_user(&q, uarg, sizeof(q)))
			return -EFAULT;
		if (!q.tid)
			return -EINVAL;
		return wind_ipi_session_create(q.tid, q.capacity);
	}
	case WIND_IOC_IPI_START: {
		struct wind_ipi_start_req q;

		if (copy_from_user(&q, uarg, sizeof(q)))
			return -EFAULT;
		return wind_ipi_sampler_start(q.interval_us);
	}
	case WIND_IOC_IPI_STOP:
		return wind_ipi_sampler_stop();
	case WIND_IOC_IPI_STATS: {
		struct wind_ipi_stats st;

		r = wind_ipi_stats_get(&st);
		if (r)
			return r;
		if (copy_to_user(uarg, &st, sizeof(st)))
			return -EFAULT;
		return 0;
	}
	case WIND_IOC_IPI_READ: {
		struct wind_ipi_fp_regs fr;

		r = wind_ipi_read_one(&fr);
		if (r)
			return r;
		if (copy_to_user(uarg, &fr, sizeof(fr)))
			return -EFAULT;
		return 0;
	}
	case WIND_IOC_IPI_WRITE: {
		struct wind_ipi_fp_regs fr;

		if (copy_from_user(&fr, uarg, sizeof(fr)))
			return -EFAULT;
		if (fr.valid)
			return wind_ipi_write_fp(&fr);
		return wind_ipi_write_regs(&fr.gp);
	}
	case WIND_IOC_PT_ADD: {
		struct wind_pt_req q;

		if (copy_from_user(&q, uarg, sizeof(q)))
			return -EFAULT;
		return wind_pt_add(q.tgid, q.va, q.len, q.kind);
	}
	case WIND_IOC_PT_DEL: {
		struct wind_pt_req q;

		if (copy_from_user(&q, uarg, sizeof(q)))
			return -EFAULT;
		return wind_pt_del(q.tgid, q.va);
	}
	case WIND_IOC_PT_CLEAR:
		wind_pt_clear();
		return 0;
	case WIND_IOC_PT_QUERY: {
		struct wind_pt_stat st[8];
		int n;

		n = wind_pt_query(st, ARRAY_SIZE(st));
		if (n < 0)
			return n;
		if (copy_to_user(uarg, st, n * sizeof(st[0])))
			return -EFAULT;
		return n;
	}
	default:
		/*
		 * 其余功能全部走原来的操作码表（读/写内存、隐藏、触摸、
		 * 陀螺仪、UDP、UXN、ACE、统计等），同一条 anon fd 的 ioctl。
		 */
		return wind_dispatch_ioctl(cmd, arg);
	}
}

static const struct file_operations wind_anon_fops = {
	.owner		= THIS_MODULE,
	.open		= wind_anon_open,
	.release	= wind_anon_release,
	.unlocked_ioctl	= wind_anon_ioctl,
};

/* ---------------- 通道建立（paradise_install_fd） ---------------- */

static int wind_anon_install_fd(int __user *out)
{
	int fd = get_unused_fd_flags(O_CLOEXEC);
	struct file *f;
	int ret;

	if (fd < 0)
		return fd;

	f = anon_inode_getfile("wind", &wind_anon_fops, NULL, O_RDWR | O_CLOEXEC);
	if (IS_ERR(f)) {
		put_unused_fd(fd);
		return PTR_ERR(f);
	}

	fd_install(fd, f);

	if (out) {
		ret = put_user(fd, out);
		if (ret)
			return ret;	/* fd 已安装，不能原地回收 */
	}
	return 0;
}

/*
 * paradise 的 supercall：
 *   kprobe pre_handler 处于原子上下文，不能在那里做 kmalloc/安装 fd（会睡眠）。
 *   paradise 的做法是用 task_work 把安装动作挂到当前进程，等它从 syscall
 *   返回用户态时再执行（paradise_install_fd_tw）。
 *   这里同样：pre_handler 只做 kmalloc(GFP_ATOMIC) + task_work_add，
 *   回调里再建 anon fd 并 put_user 写回 out。
 *
 *   不在 pre_handler 里跳过原函数：这两个 magic 不是内核认的
 *   LINUX_REBOOT_MAGIC，真正的 reboot 会以 -EINVAL 返回，没有副作用；
 *   用户态也不看返回值，只取写进 out 的 fd。
 */
struct wind_tw {
	struct callback_head twork;
	int __user *out;
};

static void wind_anon_tw_fn(struct callback_head *twork)
{
	struct wind_tw *w = (struct wind_tw *)twork;

	wind_anon_install_fd(w->out);
	kfree(w);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
#define WIND_TWA_RESUME TWA_RESUME
#else
#define WIND_TWA_RESUME true
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
typedef int (*wind_task_work_add_fn)(struct task_struct *, struct callback_head *,
				     enum task_work_notify_mode);
#else
typedef int (*wind_task_work_add_fn)(struct task_struct *, struct callback_head *,
				     bool);
#endif
static wind_task_work_add_fn g_task_work_add;

static void wind_task_work_resolve(void)
{
	if (!g_task_work_add)
		g_task_work_add = (wind_task_work_add_fn)wind_resolve_sym("task_work_add");
}

static int wind_reboot_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct pt_regs *sregs = (struct pt_regs *)regs->regs[0];
	struct wind_tw *w;
	int ret;

	/*
	 * x0 正常情况下是 syscall wrapper 传进来的 pt_regs 指针（内核地址）。
	 * 加一道高半区校验，万一有人以参数值直接调用 __arm64_sys_reboot
	 * （比如 reboot 的 magic 值当 x0），也不会去解引用非法地址而 oops。
	 */
	if ((unsigned long)sregs < 0xffff000000000000ULL)
		return 0;
	if (sregs->regs[0] != WIND_SUPER_MAGIC1 ||
	    sregs->regs[1] != WIND_SUPER_MAGIC2)
		return 0;

	if (!g_task_work_add)
		wind_task_work_resolve();
	if (!g_task_work_add)
		return 0;

	w = kmalloc(sizeof(*w), GFP_ATOMIC);
	if (!w)
		return 0;
	w->out = (int __user *)sregs->regs[3];
	init_task_work(&w->twork, wind_anon_tw_fn);
	ret = g_task_work_add(current, &w->twork, WIND_TWA_RESUME);
	if (ret)
		kfree(w);
	return 0;
}

int wind_hook_install(void)
{
	int ret;

	if (READ_ONCE(g_anon_up))
		return 0;
	wind_task_work_resolve();
	if (!g_task_work_add) {
		pr_warn("wind: task_work_add 未解析到, 通道无法安装 fd\n");
		return -ENOSYS;
	}
	memset(&g_reboot_kp, 0, sizeof(g_reboot_kp));
	g_reboot_kp.symbol_name = "__arm64_sys_reboot";
	g_reboot_kp.pre_handler = wind_reboot_pre;

	ret = register_kprobe(&g_reboot_kp);
	if (ret) {
		pr_err("wind: 注册 __arm64_sys_reboot kprobe 失败 %d\n", ret);
		return ret;
	}

	WRITE_ONCE(g_anon_up, true);
	wind_hook_stage("anon-ok");
	pr_info("wind: anon 通道就绪 (supercall 0x%x/0x%x)\n",
		WIND_SUPER_MAGIC1, WIND_SUPER_MAGIC2);
	return 0;
}

void wind_hook_remove(void)
{
	if (!READ_ONCE(g_anon_up))
		return;
	WRITE_ONCE(g_anon_up, false);
	unregister_kprobe(&g_reboot_kp);
	wind_hook_stage("anon-off");
}
