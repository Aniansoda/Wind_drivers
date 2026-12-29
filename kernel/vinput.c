#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/input.h>
#include <linux/input/mt.h>
#include <linux/device.h>
#include <linux/version.h>

#include "vinput.h"

#define WIND_VINPUT_MAX_SLOTS 10

/*
 * 参考实现是接管系统 input_dev（在 sensorsservice/触摸驱动上挂），
 * 这里做成独立虚拟设备：自建 input_dev，只上报我们注入的点。
 * 好处是不碰厂商驱动、不依赖具体机型；代价是目标应用需要能看到该设备。
 */

static struct input_dev *g_vdev;
static int g_slots;
static bool g_slot_on[WIND_VINPUT_MAX_SLOTS];

static void vinput_release_all(void)
{
	int i;

	if (!g_vdev)
		return;
	for (i = 0; i < g_slots && i < WIND_VINPUT_MAX_SLOTS; i++) {
		if (!g_slot_on[i])
			continue;
		input_mt_slot(g_vdev, i);
		input_mt_report_slot_state(g_vdev, MT_TOOL_FINGER, false);
		g_slot_on[i] = false;
	}
	input_sync(g_vdev);
}

int wind_vinput_init(int requested_slots)
{
	int i, r;

	if (g_vdev)
		return 0;
	if (requested_slots <= 0 || requested_slots > WIND_VINPUT_MAX_SLOTS)
		requested_slots = WIND_VINPUT_MAX_SLOTS;

	g_vdev = input_allocate_device();
	if (!g_vdev)
		return -ENOMEM;

	g_vdev->name = "wind-virtual-touch";
	g_vdev->id.bustype = BUS_VIRTUAL;
	g_vdev->id.vendor = 0x5744;
	g_vdev->id.product = 0x0001;
	g_vdev->id.version = 1;

	__set_bit(EV_ABS, g_vdev->evbit);
	__set_bit(EV_KEY, g_vdev->evbit);
	__set_bit(EV_SYN, g_vdev->evbit);
	__set_bit(INPUT_PROP_DIRECT, g_vdev->propbit);
	__set_bit(BTN_TOUCH, g_vdev->keybit);

	input_set_abs_params(g_vdev, ABS_MT_POSITION_X, 0, 0x7fff, 0, 0);
	input_set_abs_params(g_vdev, ABS_MT_POSITION_Y, 0, 0x7fff, 0, 0);
	input_set_abs_params(g_vdev, ABS_MT_SLOT, 0, requested_slots - 1, 0, 0);
	input_set_abs_params(g_vdev, ABS_MT_TRACKING_ID, 0, 0xffff, 0, 0);

	r = input_mt_init_slots(g_vdev, requested_slots, 0);
	if (r) {
		input_free_device(g_vdev);
		g_vdev = NULL;
		return r;
	}

	r = input_register_device(g_vdev);
	if (r) {
		input_free_device(g_vdev);
		g_vdev = NULL;
		return r;
	}

	g_slots = requested_slots;
	for (i = 0; i < g_slots; i++)
		g_slot_on[i] = false;

	pr_info("wind-vinput: 虚拟触控就绪（%d 槽位）\n", g_slots);
	return 0;
}

int wind_vinput_event(int slot, int x, int y, bool touching)
{
	if (!g_vdev)
		return -ENODEV;
	if (slot < 0 || slot >= g_slots)
		return -EINVAL;

	input_mt_slot(g_vdev, slot);
	input_mt_report_slot_state(g_vdev, MT_TOOL_FINGER, touching);
	if (touching) {
		input_report_abs(g_vdev, ABS_MT_POSITION_X, x);
		input_report_abs(g_vdev, ABS_MT_POSITION_Y, y);
	}
	input_report_key(g_vdev, BTN_TOUCH, touching ? 1 : 0);
	input_sync(g_vdev);

	g_slot_on[slot] = touching;
	return 0;
}

int wind_vinput_active(void)
{
	return g_vdev ? g_slots : 0;
}

void wind_vinput_exit(void)
{
	if (!g_vdev)
		return;
	vinput_release_all();
	input_unregister_device(g_vdev);
	g_vdev = NULL;
	g_slots = 0;
}
