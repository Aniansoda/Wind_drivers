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
#include "sym.h"
#include "nlcomm.h"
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
static void wind_nl_input(struct sk_buff *skb)
{
	const struct nlmsghdr *nlh;
	const WIND_NL_MSG *req;
	WIND_NL_MSG *reply_msg;
	struct nlmsghdr *rnlh;
	struct sk_buff *rskb;
	u32 portid;
	long ret;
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
	ret = wind_dispatch_ioctl(req->op, (unsigned long)req->arg);
	rskb = wind_alloc_skb(NLMSG_SPACE(sizeof(WIND_NL_MSG)), GFP_ATOMIC);
	if (!rskb)
		return;
	rnlh = nlmsg_put(rskb, 0, 0, 0, sizeof(WIND_NL_MSG), 0);
	if (!rnlh)
		return;
	reply_msg = (WIND_NL_MSG *)NLMSG_DATA(rnlh);
	reply_msg->magic = WIND_NL_MAGIC;
	reply_msg->op = req->op;
	reply_msg->arg = req->arg;
	reply_msg->result = ret;
	(void)wind_netlink_unicast(g_nl_sk, rskb, portid, MSG_DONTWAIT);
}
int wind_nl_install(void)
{
	struct netlink_kernel_cfg cfg;
	int unit, ret = -EOPNOTSUPP;
	int WIND_NL_UNIT_LO = WIND_NL_UNIT_MIN, WIND_NL_UNIT_HI = WIND_NL_UNIT_MAX;
	if (g_nl_sk)
		return 0;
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
	pr_info("wind: netlink 通道已关闭 (unit=%d)\n", g_nl_unit);
	g_nl_unit = -1;
}
int wind_nl_unit(void)
{
	return g_nl_unit;
}
