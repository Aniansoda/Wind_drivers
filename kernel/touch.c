/*
 * touch.c — 内核级触摸注入 (移植自 OX 驱动, 适配 Wind 的符号解析层)
 *
 * 原理: 内核里所有 input 设备挂在全局链表 input_dev_list 上。按名字找到
 * 触摸屏那个 input_dev, 直接调 input_event() 注入 ABS_MT_* 事件, 就等价于
 * 触摸驱动自己上报了一次触摸。
 *
 * 相比用户态 sendevent / 写 /dev/input/eventN:
 *   - 不需要 root 权限打开设备节点, 也没有 open/ioctl 的可审计痕迹;
 *   - 事件在 input 子系统内部产生, 和真实触摸走同一条分发路径;
 *   - 用户态 /proc/bus/input/devices 里看不到新增的 FD 持有者。
 *
 * 符号策略: input_event / input_mt_report_slot_state / input_dev_list 全部走
 * wind_kallsyms_lookup_name 运行时解析, 编译期不产生 CRC 引用 —— 否则在
 * GKI 冻结 KMI 上会 Unknown symbol 直接装不上 (input 子系统各函数并非都在
 * abi_symbollist 交集里)。
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/input.h>
#include <linux/input/mt.h>
#include <generated/uapi/linux/version.h>

#include "comm.h"
#include "sym.h"
#include "windcfg.h"
#include "touch.h"

#define WIND_MT_MAX_SLOTS 10
/* struct input_mt_slot 里 abs[] 的下标基准是 ABS_MT_FIRST = ABS_MT_TOUCH_MAJOR */
#define WIND_MT_TRACKING_IDX (ABS_MT_TRACKING_ID - ABS_MT_TOUCH_MAJOR)

/* 运行时解析出来的符号 —— 全部走函数指针, 避免编译期链接依赖 */
typedef void (*wind_input_event_fn)(struct input_dev *dev, unsigned int type,
				    unsigned int code, int value);
typedef void (*wind_input_mt_slot_fn)(struct input_dev *dev,
				      unsigned int tool_type, bool active);

static wind_input_event_fn   g_input_event;
static wind_input_mt_slot_fn g_input_mt_slot;
static struct list_head     *g_input_dev_list;

static struct input_dev *g_touch_dev;
static DEFINE_MUTEX(g_touch_lock);
static int  g_touch_slot;
static int  g_touch_down;
static int  g_touch_x;
static int  g_touch_y;

static void touch_resolve(void)
{
	if (g_input_event && g_input_mt_slot && g_input_dev_list)
		return;

	if (!g_input_event)
		g_input_event = (wind_input_event_fn)
			wind_kallsyms_lookup_name("input_event");
	if (!g_input_mt_slot)
		g_input_mt_slot = (wind_input_mt_slot_fn)
			wind_kallsyms_lookup_name("input_mt_report_slot_state");
	if (!g_input_mt_slot)
		g_input_mt_slot = (wind_input_mt_slot_fn)
			wind_kallsyms_lookup_name("input_mt_report_slot_state_keep_bt");
	if (!g_input_dev_list) {
		unsigned long a = wind_kallsyms_lookup_name("input_dev_list");

		if (a && a != (unsigned long)-1)
			g_input_dev_list = (struct list_head *)a;
	}
}

int wind_touch_bind(const char *name)
{
	struct list_head *node;
	struct input_dev *idev;

	touch_resolve();

	/* 刷入器「触摸控制」关掉时直接拒绝绑定, 避免上层以为能用 */
	if (!windcfg_touch_on()) {
		pr_info("[wind-touch] 通道已关闭 (insmod touch=0)\n");
		return -EOPNOTSUPP;
	}

	if (!name || !*name) {
		pr_warn("[wind-touch] bind: 需要设备名前缀\n");
		return -EINVAL;
	}
	if (!g_input_dev_list) {
		pr_warn("[wind-touch] bind: input_dev_list 未解析到 (需 KALLSYMS_ALL)\n");
		return -ENOENT;
	}
	if (!g_input_event || !g_input_mt_slot) {
		pr_warn("[wind-touch] bind: input_event/input_mt_report_slot_state 未解析到\n");
		return -ENOENT;
	}

	mutex_lock(&g_touch_lock);
	list_for_each(node, g_input_dev_list) {
		idev = container_of(node, struct input_dev, node);
		if (!idev->name)
			continue;
		if (!strncmp(idev->name, name, strlen(name))) {
			g_touch_dev = idev;
			g_touch_down = 0;
			g_touch_slot = 0;
			mutex_unlock(&g_touch_lock);
			pr_info("[wind-touch] 已绑定设备: %s (slots=%d)\n",
				idev->name, idev->mt ? idev->mt->num_slots : 0);
			return 0;
		}
	}
	mutex_unlock(&g_touch_lock);

	pr_warn("[wind-touch] bind: 没找到名字以 %s 开头的 input 设备\n", name);
	return -ENODEV;
}

void wind_touch_unbind(void)
{
	mutex_lock(&g_touch_lock);
	g_touch_dev = NULL;
	g_touch_down = 0;
	mutex_unlock(&g_touch_lock);
}

int wind_touch_bound(void)
{
	return g_touch_dev != NULL;
}

/* 找一个 TRACKING_ID 为负 (未被占用) 的 slot */
static int touch_find_free_slot(struct input_dev *idev)
{
	int i;

	if (!idev->mt || idev->mt->num_slots <= 0)
		return -1;

	for (i = 0; i < idev->mt->num_slots && i < WIND_MT_MAX_SLOTS; i++) {
		if (idev->mt->slots[i].abs[WIND_MT_TRACKING_IDX] < 0)
			return i;
	}
	return -1;
}

int wind_touch_inject(u8 action, u32 x, u32 y)
{
	struct input_dev *idev;
	int slot;

	if (!g_input_event || !g_input_mt_slot)
		return 0;
	if (!windcfg_touch_on())
		return 0;

	mutex_lock(&g_touch_lock);

	idev = g_touch_dev;
	if (!idev) {
		mutex_unlock(&g_touch_lock);
		return 0;
	}

	slot = touch_find_free_slot(idev);
	if (slot < 0) {
		/* 抬起时 slot 全满说明上一次 down 的 slot 已经没了, 直接用记住的 */
		if (!action)
			slot = g_touch_slot;
		else {
			mutex_unlock(&g_touch_lock);
			return 0;
		}
	}

	g_touch_slot = slot;
	g_touch_x = (int)x;
	g_touch_y = (int)y;

	g_input_event(idev, EV_ABS, ABS_MT_SLOT, slot);

	if (action) {
		g_touch_down = 1;
		g_input_mt_slot(idev, MT_TOOL_FINGER, true);
		g_input_event(idev, EV_KEY, BTN_TOUCH, 1);
		g_input_event(idev, EV_ABS, ABS_MT_POSITION_X, (int)x);
		g_input_event(idev, EV_ABS, ABS_MT_POSITION_Y, (int)y);
		g_input_event(idev, EV_ABS, ABS_MT_PRESSURE, 0x1e);
		g_input_event(idev, EV_ABS, ABS_MT_TOUCH_MAJOR, 0x1e);
		g_input_event(idev, EV_SYN, SYN_REPORT, 0);
	} else {
		g_touch_down = 0;
		g_input_event(idev, EV_KEY, BTN_TOUCH, 0);
		g_input_mt_slot(idev, MT_TOOL_FINGER, false);
		g_input_event(idev, EV_ABS, ABS_MT_TRACKING_ID, -1);
		g_input_event(idev, EV_SYN, SYN_REPORT, 0);
	}

	mutex_unlock(&g_touch_lock);
	return 1;
}

void wind_touch_exit(void)
{
	wind_touch_unbind();
}
