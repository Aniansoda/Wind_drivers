#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/string.h>

/*
 * 用 kallsyms_on_each_symbol 在内核内部按名字查地址。
 *
 * 相比原来的做法，这条路径有三个好处：
 *   1) 不装 kprobe —— 不往内核文本写 BRK（那在 EL2 机器上直接重启）
 *   2) 不读 /proc/kallsyms —— 不受 kptr_restrict=2 屏蔽（读出来全是 0）
 *   3) 不调用解析出来的函数指针 —— 之前正是这一步跳飞重启
 *
 * kallsyms_on_each_symbol 是 EXPORT_SYMBOL_GPL，本模块 MODULE_LICENSE("GPL")，
 * 可以直接链接，加载时由内核填好真实地址。
 *
 * 若目标内核没有导出它，模块加载会报 Unknown symbol —— 那是明确的、
 * 可定位的失败，而不是运行期崩溃。
 */

/*
 * 用弱引用：并非所有内核都导出这个符号（实测 5.10.209 就没有）。
 * 强引用会让整个模块加载失败（insmod 报 ENOENT = Unknown symbol），
 * 弱引用在缺失时解析为 NULL，由调用方判断后走别的路径。
 */
extern int kallsyms_on_each_symbol(int (*fn)(void *data, const char *name,
					     struct module *mod,
					     unsigned long addr),
				   void *data) __attribute__((weak));

struct ksym_want {
	const char *name;
	unsigned long addr;
};

static int ksym_cb(void *data, const char *name, struct module *mod,
		   unsigned long addr)
{
	struct ksym_want *w = data;

	/* 只要内核自身符号（mod == NULL），不要模块内部的 */
	if (mod)
		return 0;
	if (!name || !w->name)
		return 0;
	if (strcmp(name, w->name) != 0)
		return 0;
	w->addr = addr;
	return 1;	/* 找到即停止遍历 */
}

unsigned long wind_ksym_addr(const char *name)
{
	struct ksym_want w = { .name = name, .addr = 0 };

	if (!name || !*name)
		return 0;
	if (!kallsyms_on_each_symbol)
		return 0;	/* 内核未导出：交给上层其他路径 */
	kallsyms_on_each_symbol(ksym_cb, &w);
	return w.addr;
}
