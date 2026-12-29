#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/kobject.h>
#include <linux/mutex.h>
#include <linux/kprobes.h>
#include <linux/uaccess.h>
#include <linux/rcupdate.h>
#include <linux/string.h>
#include <linux/version.h>
#include <generated/uapi/linux/version.h>
#include "sym.h"
#include "modhide.h"

static int modhide = WIND_MODHIDE_FULL;
module_param(modhide, int, 0644);
MODULE_PARM_DESC(modhide, "0=off 1=list 2=list+sysfs (默认 2)");
typedef void (*wind_kobject_del_fn)(struct kobject *kobj);
typedef int  (*wind_kobject_add_fn)(struct kobject *kobj,
				    struct kobject *parent, const char *fmt, ...);
static wind_kobject_del_fn g_kobject_del;
static wind_kobject_add_fn g_kobject_add;
static DEFINE_MUTEX(g_modhide_lock);
static bool g_list_hidden;
static bool g_sysfs_hidden;
static struct kobject *g_saved_parent;
static struct kset    *g_saved_kset;
/*
 * modules 链表头缓存。摘链前必须能解析到它，否则 restore 会失败，
 * 而 free_module() 会对一个没人挂过的 list 节点做 list_del → 写 LIST_POISON → panic。
 */
static struct list_head *g_modules_head;

static bool modhide_kptr(const void *p)
{
	unsigned long v = (unsigned long)p;
	return v >= 0xffff000000000000UL;
}
static struct list_head *modhide_modules_head(void)
{
	unsigned long a = wind_kallsyms_lookup_name("modules");
	if (!a || a == (unsigned long)-1)
		return NULL;
	return (struct list_head *)a;
}
int wind_modhide_state(void)
{
	if (g_list_hidden && g_sysfs_hidden)
		return WIND_MODHIDE_FULL;
	if (g_list_hidden)
		return WIND_MODHIDE_LIST;
	if (g_sysfs_hidden)
		return WIND_MODHIDE_LIST;
	return WIND_MODHIDE_OFF;
}

int wind_modhide_list_hidden(void)
{
	return READ_ONCE(g_list_hidden) ? 1 : 0;
}

/* ---------------- rmmod 兜底 ----------------
 * 模块把自己从 modules 链表摘掉之后，delete_module() 的 find_module(name)
 * 按名字查不到 → rmmod 直接报 “module not found”(ENODEV)，而且此时
 * OP_MODULE_SHOW 也没通道可用 → 模块永远下不掉，只能重启。
 *
 * 这里在 delete_module 入口看一眼名字：是我们就先把链表项挂回去，
 * 让这次 rmmod 正常找到模块并走可卸载流程。
 * kprobe 上下文不能睡眠，所以用 __copy_from_user_inatomic 读名字。
 */
static struct kprobe g_rmmod_kp;
static bool g_rmmod_kp_on;

static int modhide_rmmod_pre(struct kprobe *p, struct pt_regs *regs)
{
	/* 模块名最长 64 字节（MODULE_NAME_LEN 在不同版本里有不同定义，这里用字面量） */
	char name[64];
	const char __user *uname;
	bool matched = false;

	(void)p;
	if (!READ_ONCE(g_list_hidden))
		return 0;
	uname = (const char __user *)regs->regs[0];
	memset(name, 0, sizeof(name));
	if (!(uname && __copy_from_user_inatomic(name, uname, sizeof(name) - 1))) {
		if (name[0] && !strncmp(name, THIS_MODULE->name, sizeof(name) - 1))
			matched = true;
	} else {
		/* 名字读不到就按“可能是我”处理：宁可短暂暴露，也别让 rmmod 卡死 */
		matched = true;
	}
	if (!matched)
		return 0;
	pr_info("[wind-modhide] 检测到 rmmod, 先恢复 module 链表以便正常卸载\n");
	wind_modhide_try_restore();
	return 0;
}

static const char *const g_rmmod_syms[] = {
	"__arm64_sys_delete_module.cfi_jt",
	"__arm64_sys_delete_module",
	"__se_sys_delete_module",
	"sys_delete_module",
};

static void modhide_rmmod_watch(void)
{
	int i;

	if (g_rmmod_kp_on)
		return;
	for (i = 0; i < ARRAY_SIZE(g_rmmod_syms); i++) {
		memset(&g_rmmod_kp, 0, sizeof(g_rmmod_kp));
		g_rmmod_kp.symbol_name = g_rmmod_syms[i];
		g_rmmod_kp.pre_handler = modhide_rmmod_pre;
		if (register_kprobe(&g_rmmod_kp) == 0) {
			g_rmmod_kp_on = true;
			pr_info("[wind-modhide] rmmod 兜底已挂: %s\n", g_rmmod_syms[i]);
			return;
		}
	}
	pr_warn("[wind-modhide] rmmod 兜底挂不上, 摘链后 rmmod 可能报 not found\n");
}

static void modhide_rmmod_unwatch(void)
{
	if (g_rmmod_kp_on) {
		unregister_kprobe(&g_rmmod_kp);
		g_rmmod_kp_on = false;
	}
}

/* ---------------- 摘除 / 恢复 ---------------- */

int wind_modhide_init(void)
{
	struct list_head *next, *prev;
	int mode = modhide;

	if (mode <= WIND_MODHIDE_OFF)
		return 0;
	mutex_lock(&g_modhide_lock);
	if (g_list_hidden || g_sysfs_hidden) {
		mutex_unlock(&g_modhide_lock);
		return 0;
	}
	/*
	 * 摘链前先确认能恢复：解析不到 modules 链表头就放弃隐藏，
	 * 否则卸载时 restore 失败会把模块变成一个无法回收的孤立节点。
	 */
	if (!g_modules_head)
		g_modules_head = modhide_modules_head();
	if (!g_modules_head) {
		mutex_unlock(&g_modhide_lock);
		pr_err("[wind-modhide] 解析不到 modules 链表头, 拒绝隐藏\n");
		return -EOPNOTSUPP;
	}
	if (mode >= WIND_MODHIDE_FULL) {
		if (!g_kobject_del)
			g_kobject_del = (wind_kobject_del_fn)
				wind_kallsyms_lookup_name("kobject_del");
		if (!g_kobject_del) {
			pr_warn("[wind-modhide] kobject_del 未解析到, 跳过 sysfs 隐藏\n");
		} else if (!THIS_MODULE->mkobj.kobj.state_in_sysfs) {
			pr_warn("[wind-modhide] 模块 kobject 不在 sysfs, 跳过\n");
		} else {
			g_saved_parent = THIS_MODULE->mkobj.kobj.parent;
			g_saved_kset   = THIS_MODULE->mkobj.kobj.kset;
			g_kobject_del(&THIS_MODULE->mkobj.kobj);
			g_sysfs_hidden = true;
			pr_info("[wind-modhide] /sys/module/%s 已摘除\n",
				THIS_MODULE->name);
		}
	}
	next = THIS_MODULE->list.next;
	prev = THIS_MODULE->list.prev;
	if (!modhide_kptr(next) || !modhide_kptr(prev) ||
	    next == &THIS_MODULE->list || prev == &THIS_MODULE->list) {
		pr_warn("[wind-modhide] module 链表状态异常, 放弃摘除 "
			"(struct module 布局可能不符)\n");
		mutex_unlock(&g_modhide_lock);
		return -EINVAL;
	}
	/* modules 链表被多处 RCU 遍历，必须用 RCU 版本 */
	list_del_rcu(&THIS_MODULE->list);
	g_list_hidden = true;
	mutex_unlock(&g_modhide_lock);
	synchronize_rcu();
	modhide_rmmod_watch();
	pr_info("[wind-modhide] module 链表已摘除: /proc/modules / lsmod 均不可见\n");
	return 0;
}

/* 只恢复链表项：不做任何可能睡眠的动作，可从 kprobe 上下文调用 */
static int modhide_list_restore_locked(void)
{
	if (!g_list_hidden)
		return 0;
	if (!g_modules_head)
		g_modules_head = modhide_modules_head();
	if (!g_modules_head) {
		pr_err("[wind-modhide] 恢复失败: 找不到 modules 链表头\n");
		return -ENOENT;
	}
	list_add_rcu(&THIS_MODULE->list, g_modules_head);
	g_list_hidden = false;
	pr_info("[wind-modhide] module 链表已恢复\n");
	return 0;
}

/* 调用方必须已持有 g_modhide_lock；kobject_add 可能睡眠，故只在正常上下文调用 */
static int modhide_restore_locked(void)
{
	int ret = 0;

	if (!g_list_hidden && !g_sysfs_hidden)
		return 0;
	ret = modhide_list_restore_locked();
	if (g_sysfs_hidden) {
		if (!g_kobject_add)
			g_kobject_add = (wind_kobject_add_fn)
				wind_kallsyms_lookup_name("kobject_add");
		if (!g_kobject_add) {
			pr_warn("[wind-modhide] kobject_add 未解析到, /sys/module 无法重建\n");
			ret = ret ? ret : -ENOENT;
		} else {
			if (g_saved_kset)
				THIS_MODULE->mkobj.kobj.kset = g_saved_kset;
			if (g_kobject_add(&THIS_MODULE->mkobj.kobj,
					  g_saved_parent, "%s",
					  THIS_MODULE->name)) {
				pr_warn("[wind-modhide] kobject_add 失败, /sys/module 未重建\n");
				ret = ret ? ret : -EIO;
			} else {
				g_sysfs_hidden = false;
				pr_info("[wind-modhide] /sys/module/%s 已重建\n",
					THIS_MODULE->name);
			}
		}
	}
	return ret;
}

int wind_modhide_restore(void)
{
	int ret;

	mutex_lock(&g_modhide_lock);
	ret = modhide_restore_locked();
	mutex_unlock(&g_modhide_lock);
	return ret;
}

/*
 * kprobe / 原子上下文专用：拿不到锁就跳过（不能在这里睡眠）。
 * 拿不到锁往往说明另一个上下文正在恢复，直接返回 -EBUSY。
 */
int wind_modhide_try_restore(void)
{
	int ret;

	if (!mutex_trylock(&g_modhide_lock))
		return -EBUSY;
	/*
	 * kprobe 上下文不能睡眠：只把链表项挂回去（rmmod 就够了），
	 * sysfs 的 kobject_add 留到 driver_unload 的正常上下文里做。
	 */
	ret = modhide_list_restore_locked();
	mutex_unlock(&g_modhide_lock);
	return ret;
}

void wind_modhide_exit(void)
{
	modhide_rmmod_unwatch();
	mutex_lock(&g_modhide_lock);
	/* 仍然隐藏时不清标志：清了会让 free_module 以为节点还在链表上 */
	if (!g_list_hidden && !g_sysfs_hidden) {
		g_modules_head = NULL;
		g_saved_parent = NULL;
		g_saved_kset = NULL;
	}
	mutex_unlock(&g_modhide_lock);
}
