#include <linux/module.h>
#include <linux/kernel.h>
#include <generated/uapi/linux/version.h>
#include <linux/netlink.h>
#include <net/netlink.h>
#include <linux/skbuff.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include <net/sock.h>
#include <net/net_namespace.h>
#include "comm.h"
#include "compat.h"
#include "sym.h"
#include "nlcomm.h"
#include <linux/workqueue.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/mm.h>
#include <linux/mmu_context.h>
#ifndef NL_CFG_F_NONROOT_RECV
#define NL_CFG_F_NONROOT_RECV (1 << 0)
#endif
#ifndef NL_CFG_F_NONROOT_SEND
#define NL_CFG_F_NONROOT_SEND (1 << 1)
#endif
#define WIND_NL_UNIT_MIN 23
#define WIND_NL_UNIT_MAX 31
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
#define WIND_NL_NEEDS_CB_MUTEX 1
#else
#define WIND_NL_NEEDS_CB_MUTEX 0
#endif
static struct sock *g_nl_sk;
static int g_nl_unit = -1;
static int nl_unit = 29;
module_param(nl_unit, int, 0644);
MODULE_PARM_DESC(nl_unit, "netlink 协议号 23..31 固定单号; -1 = 31..23 全扫(不推荐)");
#if WIND_NL_NEEDS_CB_MUTEX
static DEFINE_MUTEX(g_nl_cb_mutex);
#endif
/*
 * 为什么不能直接在 wind_nl_input() 里跑命令：
 *   netlink 的 kernel input 回调是在发送方 syscall 里、但持着 socket 锁且 BH
 *   关闭的上下文；而读内存这条链上全是会睡的操作 ——（1）kh_mmap_read_lock()
 *   要 down_read(mmap_sem)；（2）wind_map_phys() 要 vmap/vunmap；（3）大块读
 *   要 kvmalloc；（4）copy_to_user() 落到客户端缓冲区时如果那一页还没驻留，
 *   会触发缺页。这些在回调里要么被拒、要么直接失败，于是出现
 *   "客户端缓冲区页没驻留的那一次失败、下一次（页已驻留）成功"，
 *   双缓冲轮询看起来就是 1 秒能读、1 秒读不到。
 * 修法：回调只做校验 + 拷一份请求 + 抓发送方 task，然后丢给 workqueue；
 *   工作线程里 kthread_use_mm() 切到发送方的 mm 再执行、再回包，
 *   这样 copy_to_user / mmap_lock / vmap 全在可睡上下文里，读不再抖。
 */
struct wind_nl_work {
	struct work_struct work;
	WIND_NL_MSG msg;
	u32 portid;
	struct task_struct *task;
};

static struct workqueue_struct *g_nl_wq;
static atomic_t g_nl_pending = ATOMIC_INIT(0);
#define WIND_NL_MAX_PENDING 256

static void wind_nl_workfn(struct work_struct *work)
{
	struct wind_nl_work *w = container_of(work, struct wind_nl_work, work);
	struct mm_struct *mm = NULL;
	WIND_NL_MSG *reply_msg;
	struct nlmsghdr *rnlh;
	struct sk_buff *rskb;
	long ret;

	if (w->task)
		mm = kh_get_task_mm(w->task);
	if (mm) {
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0))
		kthread_use_mm(mm);
#else
		use_mm(mm);
#endif
	}

	ret = wind_dispatch_ioctl(w->msg.op, (unsigned long)w->msg.arg);

	if (mm) {
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0))
		kthread_unuse_mm(mm);
#else
		unuse_mm(mm);
#endif
		mmput(mm);
	}

	if (g_nl_sk) {
		rskb = wind_alloc_skb(NLMSG_SPACE(sizeof(WIND_NL_MSG)), GFP_KERNEL);
		if (rskb) {
			rnlh = nlmsg_put(rskb, 0, 0, 0, sizeof(WIND_NL_MSG), 0);
			if (rnlh) {
				reply_msg = (WIND_NL_MSG *)NLMSG_DATA(rnlh);
				reply_msg->magic = WIND_NL_MAGIC;
				reply_msg->op = w->msg.op;
				reply_msg->arg = w->msg.arg;
				reply_msg->result = ret;
				(void)wind_netlink_unicast(g_nl_sk, rskb, w->portid,
							   0);
			} else {
				kfree_skb(rskb);
			}
		}
	}

	if (w->task)
		put_task_struct(w->task);
	kfree(w);
	atomic_dec(&g_nl_pending);
}

static void wind_nl_input(struct sk_buff *skb)
{
	const struct nlmsghdr *nlh;
	const WIND_NL_MSG *req;
	struct wind_nl_work *w;
	u32 portid;

	if (unlikely(!skb || skb->len < NLMSG_HDRLEN + sizeof(WIND_NL_MSG)))
		return;
	nlh = nlmsg_hdr(skb);
	if (nlh->nlmsg_len < NLMSG_HDRLEN + sizeof(WIND_NL_MSG) ||
	    (size_t)nlh->nlmsg_len > skb->len)
		return;
	req = (const WIND_NL_MSG *)NLMSG_DATA(nlh);
	if (req->magic != WIND_NL_MAGIC)
		return;
	portid = NETLINK_CB(skb).portid;
	if (unlikely(portid == 0))
		return;
	if (req->op <= WIND_OP_BASE || req->op > WIND_OP_BASE + 0xFF)
		return;

	if (!g_nl_wq)
		return;
	if (atomic_read(&g_nl_pending) >= WIND_NL_MAX_PENDING)
		return;			/* 队列满了直接丢，客户端会重发 */

	w = kzalloc(sizeof(*w), GFP_ATOMIC);
	if (!w)
		return;
	INIT_WORK(&w->work, wind_nl_workfn);
	memcpy(&w->msg, req, sizeof(w->msg));
	w->portid = portid;
	w->task = current;
	get_task_struct(w->task);
	atomic_inc(&g_nl_pending);
	if (!queue_work(g_nl_wq, &w->work)) {
		atomic_dec(&g_nl_pending);
		put_task_struct(w->task);
		kfree(w);
	}
}

int wind_nl_install(void)
{
	struct netlink_kernel_cfg cfg;
	int unit, ret = -EOPNOTSUPP;
	int WIND_NL_UNIT_LO = WIND_NL_UNIT_MIN, WIND_NL_UNIT_HI = WIND_NL_UNIT_MAX;
	if (g_nl_sk)
		return 0;
	if (!g_nl_wq) {
		g_nl_wq = alloc_workqueue("wind_nl", WQ_UNBOUND | WQ_MEM_RECLAIM, 4);
		if (!g_nl_wq)
			return -ENOMEM;
	}
	if (!wind_netlink_available()) {
		pr_err("wind: netlink 符号未解析到, 无法建立通道\n");
		return -EOPNOTSUPP;
	}
	memset(&cfg, 0, sizeof(cfg));
	cfg.input = wind_nl_input;
	cfg.flags = NL_CFG_F_NONROOT_RECV | NL_CFG_F_NONROOT_SEND;
#if WIND_NL_NEEDS_CB_MUTEX
	cfg.cb_mutex = &g_nl_cb_mutex;
#endif
	{
		int lo = WIND_NL_UNIT_MIN, hi = WIND_NL_UNIT_MAX;
		if (nl_unit >= WIND_NL_UNIT_MIN && nl_unit <= WIND_NL_UNIT_MAX) {
			lo = hi = nl_unit;
		} else if (nl_unit != -1) {
			pr_warn("wind: nl_unit=%d 非法, 用默认 29\n", nl_unit);
			lo = hi = 29;
		}
		WIND_NL_UNIT_LO = lo;
		WIND_NL_UNIT_HI = hi;
	}
	for (unit = WIND_NL_UNIT_HI; unit >= WIND_NL_UNIT_LO; unit--) {
		g_nl_sk = wind_netlink_kernel_create(&init_net, unit, &cfg);
		if (IS_ERR(g_nl_sk)) {
			ret = (int)PTR_ERR(g_nl_sk);
			g_nl_sk = NULL;
			continue;
		}
		if (g_nl_sk) {
			g_nl_unit = unit;
			pr_info("wind: netlink 通道就绪 unit=%d (无设备节点) by 川上富江Tomie\n", unit);
			return 0;
		}
		ret = -EBUSY;
	}
	pr_err("wind: netlink 协议号 %d..%d 全被占用 (可用 insmod wind.ko nl_unit=N 换号)\n",
	       WIND_NL_UNIT_LO, WIND_NL_UNIT_HI);
	g_nl_sk = NULL;
	return ret;
}
void wind_nl_remove(void)
{
	if (!g_nl_sk)
		return;
	wind_netlink_kernel_release(g_nl_sk);
	g_nl_sk = NULL;
	if (g_nl_wq) {
		destroy_workqueue(g_nl_wq);
		g_nl_wq = NULL;
	}
	pr_info("wind: netlink 通道已关闭 (unit=%d)\n", g_nl_unit);
	g_nl_unit = -1;
}
int wind_nl_unit(void)
{
	return g_nl_unit;
}
