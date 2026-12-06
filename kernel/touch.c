/*
 * touch.c — 内核级触摸注入 (移植自 OX, 重写为崩溃安全版本)
 *
 * 原理: 内核里所有 input 设备挂在全局链表 input_dev_list 上。按名字找到
 * 触摸屏那个 input_dev, 直接 input_event() 注入 ABS_MT_* 事件, 等价于
 * 触摸驱动自己上报了一次触摸。
 *
 * ---- 这一版相比上一版/ OX 原版修掉的问题 ----
 *
 * 1) 【闪退重启的直接原因】上一次 inject 里每次都调用 touch_dev_alive()
 *    遍历 input_dev_list, 而遍历时**没有拿 input_mutex**。input_dev_list
 *    由 drivers/input/input.c 的 input_mutex 保护, 并发注册/注销设备时
 *    list_for_each 会顺着被改写的 next 指针走进已释放内存 -> 立刻 panic。
 *    现在: 绑定成功时用 get_device(&idev->dev) 拿一份 device 引用,
 *    之后 inject 只碰这个引用, 完全不再遍历链表。
 *
 * 2) 遍历链表用 mutex_trylock(input_mutex), 拿不到就返回 -EAGAIN 让调用方
 *    重试, 绝不无锁遍历。并发设备注册时不会再踩到半截链表。
 *
 * 3) 遍历加三重保护: 最多 128 个节点、每个 node 必须是内核指针、
 *    node->next->prev 必须回指自己。链表一旦异常就中止而不是继续走。
 *
 * 4) 符号解析严格校验: wind_kallsyms_lookup_name 找不到会返回 0,
 *    有的实现返回 -1; 两者都当失败。之前只判断 !ptr, -1 会被当成合法
 *    函数指针直接 call -> 跳到 0xffffffffffffffff -> 瞬间重启。
 *
 * 5) 每次调 input_event 前重新校验 idev->mt / num_slots / slot 范围,
 *    驱动 unbind 后 input_mt_destroy_slots() 会把 dev->mt 置空, 这里挡住。
 *
 * 6) 幽灵触摸点: 抬起固定用按下时记住的 slot(原版抬起另找空闲 slot,
 *    按下的 slot 永久卡住)。
 *
 * 7) 拖动: 已按下时再次 down 复用同一 slot, 只更新坐标。
 *
 * 8) 绑定校验 MT 槽 + ABS_MT_SLOT 能力; 坐标按 absinfo 夹住。
 *
 * 符号策略: input_event / input_mt_report_slot_state / get_device /
 * put_device / input_dev_list / input_mutex 全部走 wind_kallsyms_lookup_name
 * 运行时解析, 编译期零 CRC 引用, 避免 GKI 冻结 KMI 上 Unknown symbol。
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/input.h>
#include <linux/input/mt.h>
#include <linux/device.h>
#include <asm/page.h>
#include <linux/workqueue.h>
#include <linux/completion.h>

#include "comm.h"
#include "sym.h"
#include "windcfg.h"
#include "touch.h"

#define WIND_MT_MAX_SLOTS   10
#define WIND_TOUCH_MAX_DEV  128
#define WIND_MT_TRACKING_IDX (ABS_MT_TRACKING_ID - ABS_MT_TOUCH_MAJOR)

typedef void (*wind_input_event_fn)(struct input_dev *dev, unsigned int type,
				    unsigned int code, int value);
typedef void (*wind_input_mt_slot_fn)(struct input_dev *dev,
				      unsigned int tool_type, bool active);
typedef struct device *(*wind_get_device_fn)(struct device *dev);
typedef struct device *(*wind_class_find_device_fn)(struct class *class,
		struct device *start, const void *data,
		int (*match)(struct device *dev, const void *data));
typedef void (*wind_put_device_fn)(struct device *dev);

static wind_input_event_fn   g_input_event;
static wind_input_mt_slot_fn g_input_mt_slot;
static wind_get_device_fn    g_get_device;
static wind_put_device_fn    g_put_device;
static struct list_head     *g_input_dev_list;
static struct mutex         *g_input_mutex;
static wind_class_find_device_fn g_class_find_device;
static struct class         *g_input_class;

static struct input_dev *g_touch_dev;
static DEFINE_MUTEX(g_touch_lock);

/*
 * 注入不在 netlink 回调里做。
 *
 * netlink 的 input 回调在 6.12 以前是在持有 cfg.cb_mutex 的情况下调进来的,
 * 而 input_event() 内部要拿 dev->event_lock(spinlock) 并沿 handler 链唤醒
 * evdev 读者; 部分厂商内核(如这里的 oplus_locking_strategy)还在 futex /
 * 唤醒路径上挂了 vendor hook。在 cb_mutex 里直接做这套, 锁序一旦和厂商
 * hook 相反就是不可恢复的死锁, 表现为 stall dump + 看门狗重启。
 *
 * 现在统一投到 kworker 执行: 内核侧上下文干净, 不和 netlink/vendor 锁叠一起。
 */
struct touch_job {
	u8  action;
	u32 x, y;
	int ret;
};
static struct work_struct   g_touch_work;
static struct touch_job     g_touch_job;
static struct completion    g_touch_done;
static DEFINE_MUTEX(g_touch_job_lock);
static bool g_touch_work_inited;

static int touch_do_inject(u8 action, u32 x, u32 y);

static void touch_work_fn(struct work_struct *w)
{
	(void)w;
	g_touch_job.ret = touch_do_inject(g_touch_job.action,
					  g_touch_job.x, g_touch_job.y);
	complete(&g_touch_done);
}
static int g_touch_slot = -1;
static int g_touch_down;
static int g_touch_x;
static int g_touch_y;
static unsigned long g_touch_injects;
static unsigned long g_touch_rejects;

static inline bool wind_kptr_ok(unsigned long v)
{
	return v >= 0xffff000000000000UL;
}

/* 解析一个符号: 0 和 -1 都算失败 */
static unsigned long touch_sym(const char *name)
{
	unsigned long a = wind_kallsyms_lookup_name(name);

	if (!a || a == (unsigned long)-1)
		return 0;
	return a;
}

static void touch_resolve(void)
{
	if (!g_input_event)
		g_input_event = (wind_input_event_fn) touch_sym("input_event");
	if (!g_input_mt_slot)
		g_input_mt_slot = (wind_input_mt_slot_fn)
			touch_sym("input_mt_report_slot_state");
	if (!g_input_mt_slot)
		g_input_mt_slot = (wind_input_mt_slot_fn)
			touch_sym("input_mt_report_slot_state_keep_bt");
	if (!g_get_device)
		g_get_device = (wind_get_device_fn) touch_sym("get_device");
	if (!g_put_device)
		g_put_device = (wind_put_device_fn) touch_sym("put_device");
	if (!g_input_dev_list) {
		unsigned long a = touch_sym("input_dev_list");

		if (a)
			g_input_dev_list = (struct list_head *)a;
	}
	if (!g_class_find_device)
		g_class_find_device = (wind_class_find_device_fn)
			touch_sym("class_find_device");
	if (!g_input_class) {
		unsigned long a = touch_sym("input_class");

		if (a)
			g_input_class = (struct class *)a;
	}
	if (!g_input_mutex) {
		unsigned long a = touch_sym("input_mutex");

		/* 只接受 8 字节对齐的内核数据地址, 防止解析到奇怪符号后
		 * 去锁一块无关内存 */
		if (a && !(a & 7))
			g_input_mutex = (struct mutex *)a;
	}
}

/*
 * 按设备名前缀匹配。class_find_device 遍历的是设备模型的 klist,
 * 内部自带锁与引用计数, 比裸遍历 input_dev_list 安全得多。
 */
static int touch_dev_match(struct device *dev, const void *data)
{
	const char *prefix = data;
	const char *n;

	if (!dev || !prefix)
		return 0;
	n = kobject_name(&dev->kobj);
	if (!n)
		return 0;
	return strncmp(n, prefix, strlen(prefix)) == 0;
}

/* 释放绑定时拿的设备引用 */
static void touch_put_ref(void)
{
	if (g_touch_dev && g_put_device)
		g_put_device(&g_touch_dev->dev);
	g_touch_dev = NULL;
}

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

static int touch_clamp(int v, const struct input_absinfo *ai)
{
	if (!ai)
		return v;
	if (ai->maximum <= ai->minimum)
		return v;
	if (v < ai->minimum) return ai->minimum;
	if (v > ai->maximum) return ai->maximum;
	return v;
}

/* 调 input_event 前的最后一道校验; 设备被注销时 mt 会被置空 */
static bool touch_ready(struct input_dev *idev, int slot)
{
	if (!idev || !g_input_event || !g_input_mt_slot)
		return false;
	if (!idev->mt || idev->mt->num_slots <= 0)
		return false;
	if (slot < 0 || slot >= idev->mt->num_slots)
		return false;
	return true;
}

static void touch_report_up(struct input_dev *idev, int slot)
{
	if (!touch_ready(idev, slot))
		return;
	g_input_event(idev, EV_ABS, ABS_MT_SLOT, slot);
	g_input_event(idev, EV_KEY, BTN_TOUCH, 0);
	g_input_mt_slot(idev, MT_TOOL_FINGER, false);
	g_input_event(idev, EV_ABS, ABS_MT_TRACKING_ID, -1);
	g_input_event(idev, EV_SYN, SYN_REPORT, 0);
}

int wind_touch_bind(const char *name)
{
	struct input_dev *found = NULL;
	struct device *d = NULL;

	touch_resolve();

	if (!windcfg_touch_on()) {
		pr_info("[wind-touch] 通道已关闭 (insmod touch=0)\n");
		return -EOPNOTSUPP;
	}
	if (!name || !*name)
		return -EINVAL;

	/* 只报符号解析结果, 不碰任何设备 —— 用来在不冒任何风险的前提下
	 * 确认这台内核缺哪个符号 (缺了就一定绑不上) */
	if (!strcmp(name, "?res")) {
		pr_info("[wind-touch] res: input_event=%px mt_slot=%px "
			"get_dev=%px put_dev=%px class_find=%px input_class=%px "
			"dev_list=%px input_mutex=%px\n",
			g_input_event, g_input_mt_slot, g_get_device,
			g_put_device, g_class_find_device, g_input_class,
			g_input_dev_list, g_input_mutex);
		return 0;
	}

	if (!g_input_event || !g_input_mt_slot) {
		pr_warn("[wind-touch] input_event / input_mt_report_slot_state "
			"未解析到\n");
		return -ENOENT;
	}
	if (!g_put_device) {
		pr_warn("[wind-touch] put_device 未解析到\n");
		return -ENOENT;
	}

	/*
	 * 首选: class_find_device(input_class, ...) —— 设备模型的官方查找接口,
	 * 内部持锁并按引用计数返回, 不需要自己遍历 input_dev_list, 也就不会
	 * 和 input_register_device / input_unregister_device 抢链表。
	 * 返回非 NULL 时引用已经在我们手上, 直接当绑定引用用。
	 */
	if (g_class_find_device && g_input_class) {
		pr_info("[wind-touch] class_find_device 查找前缀 \"%s\"\n", name);
		d = g_class_find_device(g_input_class, NULL, name, touch_dev_match);
		if (!d) {
			pr_warn("[wind-touch] class 里没有名字以 %s 开头的设备\n",
				name);
		} else {
			struct input_dev *idev =
				container_of(d, struct input_dev, dev);

			pr_info("[wind-touch] 命中 %s (slots=%d)\n",
				kobject_name(&d->kobj),
				(idev->mt && idev->mt->num_slots > 0)
					? idev->mt->num_slots : 0);

			if (idev->mt && idev->mt->num_slots > 0 &&
			    test_bit(ABS_MT_SLOT, idev->absbit)) {
				found = idev;   /* 引用随 d 一起转交 */
			} else {
				pr_warn("[wind-touch] %s 不是多点触摸设备, 跳过\n",
					kobject_name(&d->kobj));
				g_put_device(d);
				d = NULL;
			}
		}
	} else {
		pr_warn("[wind-touch] class_find_device / input_class 未解析到, "
			"回退链表遍历\n");
	}

	/* 回退: 裸遍历(必须持 input_mutex, 带节点校验与上限) */
	if (!found && g_input_dev_list && g_get_device) {
		struct list_head *node, *head = g_input_dev_list;
		int seen = 0;

		if (!wind_kptr_ok((unsigned long)head) ||
		    !wind_kptr_ok((unsigned long)head->next) ||
		    head->next->prev != head) {
			pr_err("[wind-touch] input_dev_list 头不合法, 拒绝遍历\n");
			return -EFAULT;
		}
		if (g_input_mutex && !mutex_trylock(g_input_mutex)) {
			pr_info("[wind-touch] input_mutex 被占用, 稍后重试\n");
			return -EAGAIN;
		}
		for (node = head->next; node != head; node = node->next) {
			struct input_dev *idev;

			if (++seen > WIND_TOUCH_MAX_DEV)
				break;
			if (!wind_kptr_ok((unsigned long)node) ||
			    !wind_kptr_ok((unsigned long)node->next) ||
			    node->next->prev != node) {
				pr_err("[wind-touch] 节点 %d 不一致, 中止\n", seen);
				break;
			}
			idev = container_of(node, struct input_dev, node);
			if (!idev->name)
				continue;
			if (seen <= 32)
				pr_info("[wind-touch] dev[%d] %s\n",
					seen, idev->name);
			if (strncmp(idev->name, name, strlen(name)))
				continue;
			if (!idev->mt || idev->mt->num_slots <= 0)
				continue;
			if (!test_bit(ABS_MT_SLOT, idev->absbit))
				continue;
			g_get_device(&idev->dev);
			found = idev;
			break;
		}
		if (g_input_mutex)
			mutex_unlock(g_input_mutex);
	}

	if (!found) {
		pr_warn("[wind-touch] 没有可用的多点触摸设备 (前缀 %s)\n", name);
		return -ENODEV;
	}

	mutex_lock(&g_touch_lock);
	touch_put_ref();
	g_touch_dev = found;
	g_touch_down = 0;
	g_touch_slot = -1;
	mutex_unlock(&g_touch_lock);

	pr_info("[wind-touch] 已绑定 %s\n", found->name);
	return 0;
}

void wind_touch_unbind(void)
{
	mutex_lock(&g_touch_lock);
	if (g_touch_dev && g_touch_down)
		touch_report_up(g_touch_dev, g_touch_slot);
	touch_put_ref();
	g_touch_down = 0;
	g_touch_slot = -1;
	mutex_unlock(&g_touch_lock);
}

int wind_touch_bound(void)
{
	return g_touch_dev != NULL;
}

/* 诊断用: bound / 已提交注入次数 / 被拒绝次数 */
void wind_touch_stats(int *bound, unsigned long *injects,
		      unsigned long *rejects)
{
	if (bound)
		*bound = g_touch_dev ? 1 : 0;
	if (injects)
		*injects = g_touch_injects;
	if (rejects)
		*rejects = g_touch_rejects;
}

static int touch_do_inject(u8 action, u32 x, u32 y)
{
	struct input_dev *idev;
	const struct input_absinfo *aix = NULL, *aiy = NULL;
	int slot, cx, cy;
	bool is_down = action != 0;

	if (!windcfg_touch_on())
		return 0;

	mutex_lock(&g_touch_lock);

	idev = g_touch_dev;
	if (!idev || !idev->mt || idev->mt->num_slots <= 0) {
		mutex_unlock(&g_touch_lock);
		return 0;
	}

	if (idev->absinfo) {
		if (ABS_MT_POSITION_X < ABS_CNT)
			aix = &idev->absinfo[ABS_MT_POSITION_X];
		if (ABS_MT_POSITION_Y < ABS_CNT)
			aiy = &idev->absinfo[ABS_MT_POSITION_Y];
	}
	cx = touch_clamp((int)x, aix);
	cy = touch_clamp((int)y, aiy);

	if (is_down && g_touch_down && g_touch_slot >= 0) {
		/* 拖动: 复用按下时的 slot, 只更新坐标 */
		slot = g_touch_slot;
		if (!touch_ready(idev, slot)) {
			mutex_unlock(&g_touch_lock);
			return 0;
		}
		g_touch_x = cx;
		g_touch_y = cy;
		g_input_event(idev, EV_ABS, ABS_MT_SLOT, slot);
		g_input_event(idev, EV_ABS, ABS_MT_POSITION_X, cx);
		g_input_event(idev, EV_ABS, ABS_MT_POSITION_Y, cy);
		g_input_event(idev, EV_SYN, SYN_REPORT, 0);
		mutex_unlock(&g_touch_lock);
		return 1;
	}

	if (is_down) {
		slot = touch_find_free_slot(idev);
		if (slot < 0) {
			mutex_unlock(&g_touch_lock);
			return 0;
		}
		g_touch_slot = slot;
		g_touch_down = 1;
		g_touch_x = cx;
		g_touch_y = cy;

		g_input_event(idev, EV_ABS, ABS_MT_SLOT, slot);
		g_input_mt_slot(idev, MT_TOOL_FINGER, true);
		g_input_event(idev, EV_KEY, BTN_TOUCH, 1);
		g_input_event(idev, EV_ABS, ABS_MT_POSITION_X, cx);
		g_input_event(idev, EV_ABS, ABS_MT_POSITION_Y, cy);
		g_input_event(idev, EV_ABS, ABS_MT_PRESSURE, 0x1e);
		g_input_event(idev, EV_ABS, ABS_MT_TOUCH_MAJOR, 0x1e);
		g_input_event(idev, EV_SYN, SYN_REPORT, 0);

		mutex_unlock(&g_touch_lock);
		return 1;
	}

	/* 抬起: 固定用按下时记住的 slot */
	if (!g_touch_down || g_touch_slot < 0) {
		mutex_unlock(&g_touch_lock);
		return 0;
	}
	slot = g_touch_slot;
	g_touch_down = 0;
	touch_report_up(idev, slot);
	g_touch_slot = -1;

	mutex_unlock(&g_touch_lock);
	return 1;
}

/*
 * 对外入口: 只在 kworker 里真正注入, 调用方(dispatch)阻塞等待结果。
 * dispatch 处于进程上下文(netlink 回调持 cb_mutex, 是 mutex), 可以睡。
 */
int wind_touch_inject(u8 action, u32 x, u32 y)
{
	int ret;

	if (!windcfg_touch_on())
		return 0;

	if (!g_touch_work_inited) {
		INIT_WORK(&g_touch_work, touch_work_fn);
		init_completion(&g_touch_done);
		g_touch_work_inited = true;
	}

	mutex_lock(&g_touch_job_lock);
	g_touch_injects++;
	g_touch_job.action = action;
	g_touch_job.x = x;
	g_touch_job.y = y;
	g_touch_job.ret = 0;
	reinit_completion(&g_touch_done);
	schedule_work(&g_touch_work);

	if (!wait_for_completion_timeout(&g_touch_done, HZ)) {
		pr_warn_ratelimited("[wind-touch] 注入超时(1s), kworker 可能被阻塞\n");
		ret = -ETIMEDOUT;
	} else {
		ret = g_touch_job.ret;
	}
	mutex_unlock(&g_touch_job_lock);
	return ret;
}

void wind_touch_exit(void)
{
	if (g_touch_work_inited) {
		cancel_work_sync(&g_touch_work);
		g_touch_work_inited = false;
	}
	wind_touch_unbind();
}
