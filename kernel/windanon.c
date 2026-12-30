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
#include "comm.h"
#include "resolve.h"

 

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
	if (_IOC_TYPE(cmd) != WIND_IOC_MAGIC)
		return -ENOTTY;
	return wind_dispatch_ioctl(cmd, arg);
}

static const struct file_operations wind_anon_fops = {
	.owner		= THIS_MODULE,
	.open		= wind_anon_open,
	.release	= wind_anon_release,
	.unlocked_ioctl	= wind_anon_ioctl,
};

 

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
			return ret;	 
	}
	return 0;
}

 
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

static noinline __attribute__((no_sanitize("cfi"))) int wind_queue_task_work(struct wind_tw *w)
{
	return g_task_work_add(current, &w->twork, WIND_TWA_RESUME);
}

static int wind_reboot_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct pt_regs *sregs = (struct pt_regs *)regs->regs[0];
	struct wind_tw *w;
	int ret;

	

 
	if ((unsigned long)sregs < 0xffff000000000000ULL)
		return 0;
	if (sregs->regs[0] != WIND_SUPER_MAGIC1 ||
	    sregs->regs[1] != WIND_SUPER_MAGIC2)
		return 0;

	if (!g_task_work_add)
		wind_task_work_resolve();
	if (!g_task_work_add)
		return 0;

	w = kzalloc(sizeof(*w), GFP_ATOMIC);
	if (!w)
		return 0;
	w->out = (int __user *)sregs->regs[3];
	init_task_work(&w->twork, wind_anon_tw_fn);
	ret = wind_queue_task_work(w);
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
