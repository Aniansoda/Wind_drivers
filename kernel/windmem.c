#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/smp.h>
#include <linux/version.h>
#include <asm/cacheflush.h>
#include <asm/fixmap.h>
#include <asm/pgtable.h>
#include <asm/memory.h>
#include <asm/tlbflush.h>
#include <linux/stop_machine.h>

#include "memory.h"

#include "windmem.h"
#include "resolve.h"

/*
 * 对照原版的 hook_patch_text / hook_patch_prepare_pages / hotpatch_write 还原。
 * 四步：建可写别名(__set_fixmap) → 写 → 刷 I-cache + 无效化 TLB → 各核重新取指。
 */

static DEFINE_MUTEX(g_wind_patch_lock);

/*
 * 数据补丁分级开关，用于在真机上把"一装就重启"拆成可定位的步骤：
 *   0 完整执行（默认）
 *   1 只解析 set_memory_rw/set_memory_ro，不碰内存
 *   2 只做 set_memory_rw → set_memory_ro（不改内容）
 *   3 完全跳过
 * 每一步都用 printk 打点，重启前最后一条即崩点。
 */
static int data_patch_mode;
module_param_named(data_patch_mode, data_patch_mode, int, 0444);
MODULE_PARM_DESC(data_patch_mode, "0=完整 1=只解析 2=只改页权限 3=跳过");

/*
 * __set_fixmap 在部分设备内核没有导出，直接调用会让 insmod 报
 * Unknown symbol。这里用 kallsyms 解析函数指针；取不到就让
 * 解析不到就让 wind_text_patch 直接返回 -ENOENT（不提供自有回退）。
 */
typedef void (*wind_set_fixmap_fn)(enum fixed_addresses, phys_addr_t, pgprot_t);
static wind_set_fixmap_fn g_set_fixmap;
static int g_ng = -1;

static int wind_check_ng(void)
{
	long p;
	int v = 0;

	if (g_ng >= 0)
		return g_ng;
	p = wind_resolve_sym("arm64_use_ng_mappings");
	if (p)
		v = *(bool *)p ? 1 : 0;
	g_ng = v;
	return v;
}

static void wind_patch_sync(unsigned long va, size_t len)
{
	unsigned long end = va + len;

	wind_flush_kernel_code((void *)va, len);
	flush_tlb_kernel_range(va, end);
	/*
	 * local_flush_tlb_kernel_range 只有较新的树提供；
	 * 缺它就退化成整表本地失效（各核随后会被 kick_all_cpus_sync 同步）。
	 */
	if (wind_check_ng()) {
#ifdef local_flush_tlb_kernel_range
		local_flush_tlb_kernel_range(va, end);
#else
		local_flush_tlb_all();
#endif
	}
	kick_all_cpus_sync();
}

/*
 * virt_to_phys 只对线性映射有效。模块代码（vmalloc 区）用它算出来的
 * 是垃圾物理地址，再通过 fixmap 写进去就会踩坏任意内存 → panic。
 */
static phys_addr_t wind_kva_to_pa(unsigned long va)
{
	struct page *pg;

	/*
	 * 不用 is_vmalloc_or_module_addr：它在部分设备内核上没有导出，
	 * 直接引用会让 insmod 报 Unknown symbol。
	 * vmalloc_to_page 是导出的，且对线性映射返回 NULL，正好用来判别。
	 */
	pg = vmalloc_to_page((void *)(va & PAGE_MASK));
	if (pg)
		return page_to_phys(pg) + (va & ~PAGE_MASK);
	return virt_to_phys((void *)(va & PAGE_MASK));
}

static void wind_copy_via_fixmap(phys_addr_t pa, void *dst, size_t off, const u8 *src, size_t n)
{
	void *fx = (void *)fix_to_virt(FIX_TEXT_POKE0);

	(void)dst;
	g_set_fixmap(FIX_TEXT_POKE0, pa, PAGE_KERNEL);
	memcpy((u8 *)fx + off, src, n);
	/* 解除 fixmap：物理地址 0 + 无权限 */
	g_set_fixmap(FIX_TEXT_POKE0, 0, __pgprot(0));
}

static int wind_patch_apply_cb(void *data)
{
	struct wind_patch_arg {
		unsigned long va;
		const void *buf;
		size_t len;
	} *a = data;
	size_t done = 0;
	unsigned long cur = a->va;

	while (done < a->len) {
		size_t off = (size_t)(cur & ~PAGE_MASK);
		size_t chunk = min_t(size_t, a->len - done, PAGE_SIZE - off);
		phys_addr_t pa = wind_kva_to_pa(cur);

		if (!pa)
			break;

		wind_copy_via_fixmap(pa, NULL, off, (const u8 *)a->buf + done, chunk);
		done += chunk;
		cur += chunk;
	}
	if (done != a->len) {
		pr_err("wind: 补丁未完成 %zu/%zu va=%lx\n", done, a->len, a->va);
		return -EFAULT;
	}
	wind_patch_sync(a->va, a->len);
	return 0;
}

int wind_text_patch_init(void)
{
	long v;

	if (!g_set_fixmap) {
		v = wind_resolve_sym("__set_fixmap");
		if (v)
			g_set_fixmap = (wind_set_fixmap_fn)v;
	}
	(void)wind_check_ng();
	return 0;
}

int wind_text_patch(unsigned long va, const void *buf, size_t len)
{
	struct {
		unsigned long va;
		const void *buf;
		size_t len;
	} a;
	int r;

	if (!va || !buf || !len)
		return -EINVAL;
	if (!g_set_fixmap) {
		wind_text_patch_init();
		if (!g_set_fixmap)
			return -ENOENT;
	}

	a.va = va;
	a.buf = buf;
	a.len = len;

	mutex_lock(&g_wind_patch_lock);
	r = stop_machine(wind_patch_apply_cb, &a, NULL);
	mutex_unlock(&g_wind_patch_lock);
	return r;
}

bool wind_ng_mappings(void)
{
	return wind_check_ng() != 0;
}

/*
 * 数据补丁路径（对应原版 hook_patch_data + set_rodata_memory_writable）。
 *
 * 原版反汇编确认：
 *   set_rodata_memory_writable 通过 kallsyms 解析 set_memory_rw(addr, npages)
 *   hook_patch_data 里是 mutex_lock + stop_machine + 直接 memcpy，
 *   之后 dsb ishst / tlbi vaae1is / dsb ish / isb（数据向的 TLB 失效）。
 * 也就是说 rodata（sys_call_table 这类）走的是"改页权限 + 直接写"，
 * 不是文本用的 fixmap 路径。
 */
/*
 * 直接链接 set_memory_rw / set_memory_ro。
 * 它们是 arm64 的导出符号，加载时内核自动填地址：
 *   - 不需要 kallsyms（现在恒返回 0）
 *   - 不需要 kprobe（会写内核文本，EL2 机型必崩）
 * 若目标内核未导出，加载会报 Unknown symbol（明确可定位），而不是运行期崩溃。
 */
/*
 * set_memory_rw / set_memory_ro 的原型在部分内核里由
 * asm/cacheflush.h 声明、部分由 asm/set_memory.h 声明、部分根本没声明，
 * 依赖头文件会随版本变化。这里直接给出原型：
 * 它们是 arm64 的导出符号，链接时由内核解析；若未导出，加载会报
 * Unknown symbol（明确可定位），不会运行期崩溃。
 */
extern int set_memory_rw(unsigned long addr, int numpages);
extern int set_memory_ro(unsigned long addr, int numpages);

static int wind_setmem_rw(unsigned long addr, int npages)
{
	return set_memory_rw(addr, npages);
}

static int wind_setmem_ro(unsigned long addr, int npages)
{
	return set_memory_ro(addr, npages);
}

struct wind_data_arg {
	unsigned long va;
	const void *buf;
	size_t len;
};

static int wind_data_apply_cb(void *data)
{
	struct wind_data_arg *a = data;

	memcpy((void *)a->va, a->buf, a->len);
	return 0;
}

int wind_data_patch(unsigned long va, const void *buf, size_t len)
{
	struct wind_data_arg a;
	unsigned long page, npages;
	int r;

	if (!va || !buf || !len)
		return -EINVAL;
	if (READ_ONCE(data_patch_mode) == 3)
		return -EOPNOTSUPP;
	printk(KERN_ERR "wind: dp:step=mode%d va=%lx\n", READ_ONCE(data_patch_mode), va);
	
	page = va & PAGE_MASK;
	npages = (int)(((va + len - 1) & PAGE_MASK) - page) / PAGE_SIZE + 1;

	if (READ_ONCE(data_patch_mode) == 1)
		return 0;

	mutex_lock(&g_wind_patch_lock);
	printk(KERN_ERR "wind: dp:rw-enter page=%lx n=%lu\n", page, npages);
	r = wind_setmem_rw(page, (int)npages);
	printk(KERN_ERR "wind: dp:rw=%d\n", r);
	if (r)
		goto out;
	if (READ_ONCE(data_patch_mode) == 2) {
		int rr = wind_setmem_ro(page, (int)npages);

		printk(KERN_ERR "wind: dp:ro-only=%d\n", rr);
		r = rr;
		goto out;
	}

	a.va = va;
	a.buf = buf;
	a.len = len;
	printk(KERN_ERR "wind: dp:stop-enter\n");
	r = stop_machine(wind_data_apply_cb, &a, NULL);
	printk(KERN_ERR "wind: dp:stop=%d\n", r);

	{
		int rr = wind_setmem_ro(page, (int)npages);

		if (!r && rr)
			r = rr;
	}
	if (!r)
		wind_flush_kernel_code((void *)page, npages * PAGE_SIZE);
	flush_tlb_kernel_range(page, page + npages * PAGE_SIZE);
	kick_all_cpus_sync();
out:
	mutex_unlock(&g_wind_patch_lock);
	return r;
}
