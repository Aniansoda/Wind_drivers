/*
 * touch.c — 内核级触摸注入 (移植自 OX 驱动, 适配 Wind 符号层并修掉原版缺陷)
 *
 * 原理: 内核里所有 input 设备挂在全局链表 input_dev_list 上。按名字找到
 * 触摸屏那个 input_dev, 直接调 input_event() 注入 ABS_MT_* 事件, 等价于
 * 触摸驱动自己上报了一次触摸。
 *
 * 相比用户态 sendevent / 写 /dev/input/eventN:
 *   - 不需要 root 打开设备节点, 没有 open/ioctl 的审计痕迹;
 *   - 事件在 input 子系统内部产生, 和真实触摸走同一条分发路径;
 *   - /proc/bus/input/devices 里看不到额外 FD 持有者。
 *
 * ---- 相对 OX 原版修掉的缺陷 ----
 * 1) 幽灵触摸点 (最严重): 原版抬起时用 ox_find_free_slot() 现找一个空 slot,
 *    而按下时占的 slot 此时正是"非空", 于是抬起事件打在另一个空闲 slot 上,
 *    按下的那个 slot 永远停在 pressed —— 屏幕上会留一个卡死的触点, 且下一次
 *    down 又占新 slot, 越积越多直到 slot 用尽。现在抬起固定用按下时记住的
 *    g_touch_slot。
 * 2) 拖动支持: 已按下状态下再次 down 复用同一个 slot, 只更新坐标不重发
 *    tracking state, 这样长按拖动/滑动是连续的, 而不是"抬起再按下"。
 * 3) 绑定校验: 原版只比对名字就绑定成功。现在额外要求设备带 MT 槽
 *    (idev->mt) 且支持 ABS_MT_SLOT, 单点设备直接拒绝, 避免注入无效事件。
 * 4) 悬空指针: 触摸屏驱动 unbind 后 input_dev 会被释放, 原版 g_touch_dev
 *    随之变野指针。现在每次注入前在 input_dev_list 上确认设备还在。
 * 5) 坐标越界: 用 absinfo 的 min/max 夹住, 越界坐标会被 input core 丢弃,
 *    表现为"点了没反应"。
 * 6) 卸载兜底: 卸载时若还按着, 先补一次抬起, 否则游戏里会留一个死触点。
 *
 * 符号策略: input_event / input_mt_report_slot_state / input_dev_list 全部走
 * wind_kallsyms_lookup_name 运行时解析, 编译期零 CRC 引用 —— 否则在 GKI
 * 冻结 KMI 上会 Unknown symbol 直接装不上。
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/input.h>
#include <linux/input/mt.h>

#include "comm.h"
#include "sym.h"
#include "windcfg.h"
#include "touch.h"

#define WIND_MT_MAX_SLOTS 10
/* struct input_mt_slot 的 abs[] 下标基准是 ABS_MT_FIRST = ABS_MT_TOUCH_MAJOR */
#define WIND_MT_TRACKING_IDX (ABS_MT_TRACKING_ID - ABS_MT_TOUCH_MAJOR)

typedef void (*wind_input_event_fn)(struct input_dev *dev, unsigned int type,
				    unsigned int code, int value);
typedef void (*wind_input_mt_slot_fn)(struct input_dev *dev,
				      unsigned int tool_type, bool active);

static wind_input_event_fn   g_input_event;
static wind_input_mt_slot_fn g_input_mt_slot;
static struct list_head     *g_input_dev_list;

static struct input_dev *g_touch_dev;
static DEFINE_MUTEX(g_touch_lock);
static int g_touch_slot = -1;   /* -1 = 没有按下 */
static int g_touch_down;
static int g_touch_x;
static int g_touch_y;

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

/* 设备是否还活着: 在 input_dev_list 上重新确认一遍, 防 unbind 后的野指针 */
static bool touch_dev_alive(struct input_dev *idev)
{
	struct list_head *node;
	struct input_dev *cur;

	if (!idev || !g_input_dev_list)
		return false;

	list_for_each(node, g_input_dev_list) {
		cur = container_of(node, struct input_dev, node);
		if (cur == idev)
			return true;
	}
	return false;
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

/* 夹到设备 absinfo 范围内; 越界坐标会被 input core 丢掉 */
static int touch_clamp_x(struct input_dev *idev, int v)
{
	int lo, hi;

	if (ABS_MT_POSITION_X >= ABS_CNT || !idev->absinfo)
		return v;
	lo = idev->absinfo[ABS_MT_POSITION_X].minimum;
	hi = idev->absinfo[ABS_MT_POSITION_X].maximum;
	if (hi <= lo)
		return v;
	if (v < lo) return lo;
	if (v > hi) return hi;
	return v;
}

static int touch_clamp_y(struct input_dev *idev, int v)
{
	int lo, hi;

	if (ABS_MT_POSITION_Y >= ABS_CNT || !idev->absinfo)
		return v;
	lo = idev->absinfo[ABS_MT_POSITION_Y].minimum;
	hi = idev->absinfo[ABS_MT_POSITION_Y].maximum;
	if (hi <= lo)
		return v;
	if (v < lo) return lo;
	if (v > hi) return hi;
	return v;
}

static void touch_report_up_locked(struct input_dev *idev, int slot)
{
	g_input_event(idev, EV_ABS, ABS_MT_SLOT, slot);
	g_input_event(idev, EV_KEY, BTN_TOUCH, 0);
	g_input_mt_slot(idev, MT_TOOL_FINGER, false);
	g_input_event(idev, EV_ABS, ABS_MT_TRACKING_ID, -1);
	g_input_event(idev, EV_SYN, SYN_REPORT, 0);
}

int wind_touch_bind(const char *name)
{
	struct list_head *node;
	struct input_dev *idev;

	touch_resolve();

	/* 刷入器「触摸控制」关掉时直接拒绝绑定 */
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
		if (strncmp(idev->name, name, strlen(name)))
			continue;

		/* 名字对上还要确认它真是多点触摸屏 */
		if (!idev->mt || idev->mt->num_slots <= 0) {
			pr_warn("[wind-touch] %s 不是多点触摸设备 (无 MT slot), 跳过\n",
				idev->name);
			continue;
		}
		if (!test_bit(ABS_MT_SLOT, idev->absbit)) {
			pr_warn("[wind-touch] %s 不支持 ABS_MT_SLOT, 跳过\n",
				idev->name);
			continue;
		}

		g_touch_dev = idev;
		g_touch_down = 0;
		g_touch_slot = -1;
		mutex_unlock(&g_touch_lock);
		pr_info("[wind-touch] 已绑定设备: %s (slots=%d, x=[%d,%d] y=[%d,%d])\n",
			idev->name, idev->mt->num_slots,
			idev->absinfo ? idev->absinfo[ABS_MT_POSITION_X].minimum : -1,
			idev->absinfo ? idev->absinfo[ABS_MT_POSITION_X].maximum : -1,
			idev->absinfo ? idev->absinfo[ABS_MT_POSITION_Y].minimum : -1,
			idev->absinfo ? idev->absinfo[ABS_MT_POSITION_Y].maximum : -1);
		return 0;
	}
	mutex_unlock(&g_touch_lock);

	pr_warn("[wind-touch] bind: 没找到可用的多点触摸设备 (前缀 %s)\n", name);
	return -ENODEV;
}

void wind_touch_unbind(void)
{
	mutex_lock(&g_touch_lock);
	if (g_touch_dev && g_touch_down && touch_dev_alive(g_touch_dev))
		touch_report_up_locked(g_touch_dev, g_touch_slot);
	g_touch_dev = NULL;
	g_touch_down = 0;
	g_touch_slot = -1;
	mutex_unlock(&g_touch_lock);
}

int wind_touch_bound(void)
{
	return g_touch_dev != NULL;
}

int wind_touch_inject(u8 action, u32 x, u32 y)
{
	struct input_dev *idev;
	int slot;
	bool is_down = action != 0;

	if (!g_input_event || !g_input_mt_slot)
		return 0;
	if (!windcfg_touch_on())
		return 0;

	mutex_lock(&g_touch_lock);

	idev = g_touch_dev;
	if (!idev || !touch_dev_alive(idev)) {
		if (idev && !touch_dev_alive(idev)) {
			pr_warn("[wind-touch] 已绑定的设备消失, 自动解绑\n");
			g_touch_dev = NULL;
			g_touch_down = 0;
			g_touch_slot = -1;
		}
		mutex_unlock(&g_touch_lock);
		return 0;
	}

	if (is_down) {
		if (g_touch_down && g_touch_slot >= 0) {
			/* 拖动: 复用按下时的 slot, 只更新坐标 */
			slot = g_touch_slot;
			g_touch_x = touch_clamp_x(idev, (int)x);
			g_touch_y = touch_clamp_y(idev, (int)y);

			g_input_event(idev, EV_ABS, ABS_MT_SLOT, slot);
			g_input_event(idev, EV_ABS, ABS_MT_POSITION_X, g_touch_x);
			g_input_event(idev, EV_ABS, ABS_MT_POSITION_Y, g_touch_y);
			g_input_event(idev, EV_SYN, SYN_REPORT, 0);

			mutex_unlock(&g_touch_lock);
			return 1;
		}
		slot = touch_find_free_slot(idev);
		if (slot < 0) {
			mutex_unlock(&g_touch_lock);
			return 0;
		}
		g_touch_slot = slot;
		g_touch_down = 1;
		g_touch_x = touch_clamp_x(idev, (int)x);
		g_touch_y = touch_clamp_y(idev, (int)y);

		g_input_event(idev, EV_ABS, ABS_MT_SLOT, slot);
		g_input_mt_slot(idev, MT_TOOL_FINGER, true);
		g_input_event(idev, EV_KEY, BTN_TOUCH, 1);
		g_input_event(idev, EV_ABS, ABS_MT_POSITION_X, g_touch_x);
		g_input_event(idev, EV_ABS, ABS_MT_POSITION_Y, g_touch_y);
		g_input_event(idev, EV_ABS, ABS_MT_PRESSURE, 0x1e);
		g_input_event(idev, EV_ABS, ABS_MT_TOUCH_MAJOR, 0x1e);
		g_input_event(idev, EV_SYN, SYN_REPORT, 0);

		mutex_unlock(&g_touch_lock);
		return 1;
	}

	/* 抬起: 永远用按下时记住的 slot, 绝不能另找一个空闲 slot
	 * (原版就是这里写错, 导致按下的 slot 永久卡住 = 幽灵触点) */
	if (!g_touch_down || g_touch_slot < 0) {
		mutex_unlock(&g_touch_lock);
		return 0;   /* 没按下过, 抬起是 no-op */
	}
	slot = g_touch_slot;
	g_touch_down = 0;
	touch_report_up_locked(idev, slot);
	g_touch_slot = -1;

	mutex_unlock(&g_touch_lock);
	return 1;
}

void wind_touch_exit(void)
{
	wind_touch_unbind();
}
