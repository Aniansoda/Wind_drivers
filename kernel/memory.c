#include "memory.h"
#include "compat.h"
#include "sym.h"
#include <linux/kconfig.h>
#include <linux/tty.h>
#include <linux/io.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/gfp.h>
#include <linux/sched.h>
#include <linux/uaccess.h>
#include <generated/uapi/linux/version.h>
/* 4.9 没有 linux/sched/mm.h（4.11 才拆出去），统一用版本宏兜住 */
#include <linux/version.h>
#if (LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0))
#include <linux/sched/mm.h>
#endif
#include <linux/highmem.h>
#include <linux/mm_types.h>
#include <linux/pagemap.h>
#include <linux/mman.h>
#include <linux/vmalloc.h>
#include <linux/string.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/jiffies.h>
#include <linux/spinlock.h>
#include <linux/atomic.h>
#include <linux/err.h>
#include <linux/kthread.h>
#include <linux/completion.h>
#include <linux/workqueue.h>
#include <asm/cpu.h>
#include <asm/io.h>
#include <asm/page.h>
#include <asm/pgtable.h>
#include <asm/memory.h>
#include <asm/cacheflush.h>
#include <asm/sysreg.h>
#define WIND_SELF_MAX (1u * 1024 * 1024)
/* 自读/自写一次最多 kvmalloc 这么多, 总长度不设上限(按块循环) */
#define WIND_SELF_CHUNK (256u * 1024u)
static struct wind_phys_map wind_map_phys(phys_addr_t pa, size_t size)
{
	struct wind_phys_map m = { .area = NULL, .addr = NULL };
	unsigned long addr, end;
	int ret;
	pa &= PAGE_MASK;
	size = PAGE_ALIGN(size);
	if (!size)
		return m;
	if (!wind_pa_is_ram(pa))
		return m;
	m.area = wind_get_vm_area_caller(size, VM_IOREMAP, VMALLOC_START, VMALLOC_END,
					__builtin_return_address(0));
	if (!m.area)
		return m;
	m.addr = m.area->addr;
	addr = (unsigned long)m.addr;
	end = addr + size;
	ret = wind_ioremap_page_range(addr, end, pa, PAGE_KERNEL);
	if (ret) {
		wind_vunmap(m.addr, m.area);
		m.area = NULL;
		m.addr = NULL;
	}
	return m;
}
static void wind_unmap_phys(struct wind_phys_map *m)
{
	if (!m || !m->area)
		return;
	wind_vunmap(m->addr, m->area);
	m->area = NULL;
	m->addr = NULL;
}
#if defined(CONFIG_PGTABLE_LEVELS) && (CONFIG_PGTABLE_LEVELS > 0)
#define WIND_PGTABLE_LEVELS CONFIG_PGTABLE_LEVELS
#else
#define WIND_PGTABLE_LEVELS 4
#endif
#define WIND_PT_BITS	(PAGE_SHIFT - 3)
#define WIND_PT_IDXMASK	((1UL << WIND_PT_BITS) - 1)
#define WIND_PTE_AF	((pteval_t)1 << 10)
static inline unsigned long wind_lidx(unsigned long va, int lv)
{
	return (va >> (PAGE_SHIFT + (unsigned int)lv * WIND_PT_BITS)) & WIND_PT_IDXMASK;
}
static int wind_pgtable_levels_cached;
static int wind_ttbr1_vabits(void)
{
	u64 tcr = read_sysreg(tcr_el1);
	u32 t1sz = (u32)((tcr >> 16) & 0x3fUL);
	int vabits = 64 - (int)t1sz;
	if (vabits < 32 || vabits > 52)
		return 0;
	return vabits;
}
static int mm_pgd_off = -1;
module_param(mm_pgd_off, int, 0644);
MODULE_PARM_DESC(mm_pgd_off, "-1=编译期 offsetof(struct mm_struct,pgd); 否则按此字节偏移取");
static int mm_task_size_off = -1;
module_param(mm_task_size_off, int, 0644);
MODULE_PARM_DESC(mm_task_size_off, "-1=编译期 offsetof(mm_struct,task_size); 否则按此字节偏移取");
static atomic_t g_pgd_bad = ATOMIC_INIT(0);
static inline bool wind_kaddr_ok(const void *p)
{
	return ((unsigned long)p >> 48) == 0xffffUL;
}
static inline pgd_t *wind_mm_pgd(struct mm_struct *mm)
{
	pgd_t *pgd;
	if (!mm)
		return NULL;
	if (mm_pgd_off >= 0 && mm_pgd_off <= 4096)
		pgd = *(pgd_t **)((char *)mm + mm_pgd_off);
	else
		pgd = mm->pgd;
	if (!wind_kaddr_ok(pgd)) {
		if (atomic_inc_return(&g_pgd_bad) <= 3)
			pr_err("wind: mm->pgd 取到非内核地址 %px (mm=%px, off=%d) —— "
			       "struct mm_struct 布局不符, 用 mm_pgd_off= 指定真实偏移\n",
			       pgd, mm, mm_pgd_off);
		return NULL;
	}
	return pgd;
}
static inline unsigned long wind_mm_task_size(struct mm_struct *mm)
{
	if (!mm)
		return 0;
	if (mm_task_size_off >= 0 && mm_task_size_off <= 4096)
		return *(unsigned long *)((char *)mm + mm_task_size_off);
	return mm->task_size;
}
/* 用户态地址判定: 不再直接用 mm->task_size 硬比。
 * task_size 读成 0(结构体布局对不上/PF_KTHREAD)时旧代码会把所有合法用户
 * 地址都判成 -EFAULT, 这是 clonebp SET 返回 -14 的一个来源。 */
bool wind_is_user_va(struct mm_struct *mm, unsigned long va)
{
	unsigned long ts = wind_mm_task_size(mm);

	if (!ts || ts > (1UL << 52))
		ts = 1UL << 48;
	if (va < (1UL << 12))
		return false;
	return va < ts;
}
/* 物理地址必须落在 RAM 里才允许 ioremap/memcpy: pte_pfn() 对设备内存、
 * ZONE_DEVICE、PGTABLE 之类的页也会返回看着正常的 pfn, 拿它去 memcpy 会
 * 触发 external abort, 表现就是"读到某个地址设备直接重启"。 */
bool wind_pa_is_ram(phys_addr_t pa)
{
	unsigned long pfn = __phys_to_pfn(pa & PAGE_MASK);

	if (!pfn_valid(pfn))
		return false;
	return pfn_to_page(pfn) != NULL;
}
/*
 * 从用户 PTE 翻出来的数据页才走这一档。
 * 注意不能拿它去过滤页表页: 页表页本身带 PageTable 标志, 而遍历页表时
 * 必须先把页表页 ioremap 下来 —— 早前把这两件事混在一起, 结果所有
 * 跨进程读写/clonebp/pagehook 的页表遍历全被自己挡死(实测 ret=-5/-2/-14)。
 */
bool wind_pa_is_user_data(phys_addr_t pa)
{
	unsigned long pfn = __phys_to_pfn(pa & PAGE_MASK);
	struct page *page;

	if (!wind_pa_is_ram(pa))
		return false;
	page = pfn_to_page(pfn);
	/* Reserved: 空洞/固件保留区/MMIO; Table: 页表页; count==0: 已释放 */
	if (PageReserved(page) || PageTable(page))
		return false;
	if (!page_count(page))
		return false;
	return true;
}
/* 写方向再严一档: 用户 PTE 翻出来的页一定是被映射着的(mapcount>=1),
 * 不是就说明这个 PA 是从陈旧/错误的页表项解出来的, 写下去就是改别人的内存。
 * 读不套这一条: VM_PFNMAP 之类(ashmem/graphics buffer)没有 rmap, 但读是安全的,
 * 只管住"写"这一侧, 免得把正常的读也拒掉。 */
bool wind_pa_may_write(phys_addr_t pa)
{
	unsigned long pfn = __phys_to_pfn(pa & PAGE_MASK);
	struct page *page;

	if (!wind_pa_is_user_data(pa))
		return false;
	page = pfn_to_page(pfn);
	/* 6.12 起 page_mapcount() 被撤了(改 folio API), 这里直接读 _mapcount:
	 * 普通页 -1 表示没被任何页表映射, >=0 表示至少映射了一次。 */
	return atomic_read(&page->_mapcount) >= 0;
}
/* 最近一次跨进程读写的现场。这个 ko 里 pr_info / pr_err / printk 全被
 * windlog.h 编译成空, 设备重启之后就什么都没了; 这几个原子变量挂在 diag
 * 上, 重启前后 cat 一下就知道最后一条读写的是哪个 va/pa、在哪一步失败。 */
static atomic_t g_x_last_kind;
static atomic_t g_x_last_err;
static atomic_t g_x_last_len;
static atomic64_t g_x_last_va;
static atomic64_t g_x_last_pa;
static void wind_xfer_note(int kind, uintptr_t va, phys_addr_t pa, size_t len, int err)
{
	atomic_set(&g_x_last_kind, kind);
	atomic_set(&g_x_last_err, err);
	atomic_set(&g_x_last_len, (int)len);
	atomic64_set(&g_x_last_va, (s64)va);
	atomic64_set(&g_x_last_pa, (s64)pa);
}
int wind_xfer_last(char *buf, size_t len)
{
	int n;

	if (!buf || len < 32)
		return 0;
	if (!atomic_read(&g_x_last_kind))
		return snprintf(buf, len, "xfer-last: none\n");
	n = snprintf(buf, len, "xfer-last: %s va=%#llx pa=%#llx len=%d err=%d\n",
		     atomic_read(&g_x_last_kind) == 2 ? "write" : "read",
		     (unsigned long long)atomic64_read(&g_x_last_va),
		     (unsigned long long)atomic64_read(&g_x_last_pa),
		     atomic_read(&g_x_last_len), atomic_read(&g_x_last_err));
	return n < (int)len ? n : (int)len - 1;
}
static int trace_read;
module_param(trace_read, int, 0644);
MODULE_PARM_DESC(trace_read, ">0 时前 N 次读打印 va/pa/结果, 定位读路径 panic 用");
static atomic_t g_trace_seq = ATOMIC_INIT(0);
static inline bool wind_tracing(void)
{
	return trace_read > 0 && atomic_read(&g_trace_seq) <= trace_read;
}
static int wind_pgtable_levels(void)
{
	int lv = READ_ONCE(wind_pgtable_levels_cached);
	int vabits, n;
	if (lv)
		return lv;
	vabits = wind_ttbr1_vabits();
	if (!vabits && current && current->mm) {
		unsigned long ts = wind_mm_task_size(current->mm);
		if (ts >= (1UL << 32))
			vabits = 63 - __builtin_clzll((unsigned long long)ts);
	}
	if (vabits < 25)
		vabits = 39;
	n = (vabits - PAGE_SHIFT + WIND_PT_BITS - 1) / WIND_PT_BITS;
	if (n < 3 || n > 5)
		n = 3;
	WRITE_ONCE(wind_pgtable_levels_cached, n);
	pr_info("wind: vabits=%d pgtables=%d level(s)\n", vabits, n);
	return n;
}
#define WIND_TR_SLOTS 4096
struct wind_tr_slot {
	unsigned long va_page;
	phys_addr_t pa_page;
	unsigned long stamp;
};
static struct wind_tr_slot g_tr_slots[WIND_TR_SLOTS];
static DEFINE_SPINLOCK(g_tr_lock);
static atomic64_t g_stat_tr_hits = ATOMIC64_INIT(0);
static atomic64_t g_stat_tr_misses = ATOMIC64_INIT(0);
static int tr_cache = 0;
module_param(tr_cache, int, 0644);
MODULE_PARM_DESC(tr_cache, "1=缓存 VA->PA 翻译(快, 但 2s 内目标可能已经 remap/释放, 读到旧页) 0=每次重新遍历页表(默认, 安全)");
static int tr_ttl_ms = 2000;
module_param(tr_ttl_ms, int, 0644);
MODULE_PARM_DESC(tr_ttl_ms, "翻译缓存存活毫秒数, 默认 2000");
void wind_tr_cache_purge(void)
{
	unsigned long flags;
	spin_lock_irqsave(&g_tr_lock, flags);
	memset(g_tr_slots, 0, sizeof(g_tr_slots));
	spin_unlock_irqrestore(&g_tr_lock, flags);
}
static bool wind_tr_lookup(unsigned long va_page, phys_addr_t *pa_page)
{
	struct wind_tr_slot *s;
	bool hit = false;
	if (!tr_cache)
		return false;
	s = &g_tr_slots[(va_page >> PAGE_SHIFT) & (WIND_TR_SLOTS - 1)];
	spin_lock(&g_tr_lock);
	if (s->va_page == va_page && s->pa_page &&
	    time_before(jiffies, s->stamp + msecs_to_jiffies(tr_ttl_ms))) {
		*pa_page = s->pa_page;
		hit = true;
	}
	spin_unlock(&g_tr_lock);
	if (hit)
		atomic64_inc(&g_stat_tr_hits);
	else
		atomic64_inc(&g_stat_tr_misses);
	return hit;
}
static void wind_tr_store(unsigned long va_page, phys_addr_t pa_page)
{
	struct wind_tr_slot *s;
	if (!tr_cache || !pa_page)
		return;
	s = &g_tr_slots[(va_page >> PAGE_SHIFT) & (WIND_TR_SLOTS - 1)];
	spin_lock(&g_tr_lock);
	s->va_page = va_page;
	s->pa_page = pa_page & PAGE_MASK;
	s->stamp = jiffies;
	spin_unlock(&g_tr_lock);
}
static pte_t *wind_mm_pte_locate_at(struct mm_struct *mm, unsigned long va,
				    int levels, struct wind_phys_map *out_m)
{
	pgd_t *pgd;
	phys_addr_t pa;
	struct wind_phys_map m;
	pteval_t val, type;
	int lv;
	if (!mm || levels < 3 || levels > 5)
		return NULL;
	va &= PAGE_MASK;
	pgd = wind_mm_pgd(mm);
	if (!pgd)
		return NULL;
	pgd += wind_lidx(va, levels - 1);
	if (wind_tracing())
		pr_info("wind: pgd=%px va=%lx levels=%d\n", pgd, va, levels);
	val = pgd_val(*pgd);
	if (!val || (val & 0x3) != 0x3)
		return NULL;
	pa = (phys_addr_t)(val & PHYS_MASK & (s32)PAGE_MASK);
	if (!pa || !IS_ALIGNED(pa, PAGE_SIZE))
		return NULL;
	for (lv = levels - 2; lv >= 0; lv--) {
		pteval_t *entry;
		m = wind_map_phys(pa, PAGE_SIZE);
		if (!m.addr)
			return NULL;
		entry = (pteval_t *)m.addr + wind_lidx(va, lv);
		val = READ_ONCE(*entry);
		if (!val) {
			wind_unmap_phys(&m);
			return NULL;
		}
		type = val & 0x3;
		if (lv == 0) {
			if (type != 0x3) {
				wind_unmap_phys(&m);
				return NULL;
			}
			if (out_m)
				*out_m = m;
			else
				wind_unmap_phys(&m);
			return (pte_t *)entry;
		}
		if (type != 0x3) {
			wind_unmap_phys(&m);
			return NULL;
		}
		pa = (phys_addr_t)(val & PHYS_MASK & (s32)PAGE_MASK);
		wind_unmap_phys(&m);
		if (!pa || !IS_ALIGNED(pa, PAGE_SIZE))
			return NULL;
	}
	return NULL;
}
static pte_t *wind_mm_pte_locate(struct mm_struct *mm, unsigned long va,
				 struct wind_phys_map *out_m)
{
	return wind_mm_pte_locate_at(mm, va, wind_pgtable_levels(), out_m);
}
phys_addr_t translate_linear_address(struct mm_struct *mm, uintptr_t va)
{
	struct wind_phys_map m = { .area = NULL, .addr = NULL };
	unsigned long va_page = va & PAGE_MASK;
	pte_t *pte;
	phys_addr_t pa;
	if (!mm)
		return 0;
	if (wind_tr_lookup(va_page, &pa))
		return pa + (va & (PAGE_SIZE - 1));
	/* 快路径: 页表页走 map_cache, 不再每层 vmap 一次 */
	{
		int cerr = -EINVAL;
		u64 v = wind_pte_read_cached(mm, (unsigned long)va, &cerr);

		if (!cerr) {
			pte_t tv;

			if (!(v & 1))
				return 0;
			/* 用 pte_pfn() 而不是裸掩码: 52bit PA 的高位在 PTE
			 * 的 bit9:8, 直接 & PTE_ADDR_MASK 会丢高位 -> 翻译到
			 * 完全不同的物理页 */
			tv = __pte(v);
			pa = (phys_addr_t)(pte_pfn(tv) << PAGE_SHIFT) +
			     (va & (PAGE_SIZE - 1));
			if (!wind_pa_is_user_data(pa & PAGE_MASK))
				return 0;
			wind_tr_store(va_page, pa & PAGE_MASK);
			return pa;
		}
		/* cerr == -EAGAIN: 抢不到缓存锁, 走下面的慢路径 */
	}
	pte = wind_mm_pte_locate(mm, va, &m);
	if (!pte)
		return 0;
	if (pte_none(wind_ptep_get(pte)) || !pte_present(wind_ptep_get(pte))) {
		wind_unmap_phys(&m);
		return 0;
	}
	pa = (phys_addr_t)(pte_pfn(wind_ptep_get(pte)) << PAGE_SHIFT) +
	     (va & (PAGE_SIZE - 1));
	wind_unmap_phys(&m);
	if (!wind_pa_is_user_data(pa & PAGE_MASK))
		return 0;
	wind_tr_store(va_page, pa & PAGE_MASK);
	return pa;
}
static inline void wind_flush_tlb_va(unsigned long va)
{
	asm volatile("dsb ishst\n"
		     "\ttlbi vaae1is, %0\n"
		     "\tdsb ish\n"
		     "\tisb\n"
		     : : "r" (va >> PAGE_SHIFT) : "memory");
}
int wind_kernel_page_ro_state(unsigned long va, bool *is_ro);
static bool allow_block_patch;
module_param(allow_block_patch, bool, 0644);
MODULE_PARM_DESC(allow_block_patch, "force allow AP[2] patch on executable block leaf");
static int wind_kpage_validate(unsigned long va, int levels, bool *leaf_block,
			       pteval_t *leaf_val)
{
	struct wind_phys_map m;
	phys_addr_t pa;
	pteval_t val, type;
	int lv;
	if (levels < 3 || levels > 5)
		return -EINVAL;
	if (!(va >> 63)) {
		pr_err("wind: force_rw va=%lx 不在内核高半区\n", va);
		return -EINVAL;
	}
	pa = (phys_addr_t)(read_sysreg(ttbr1_el1) & PHYS_MASK & (s32)PAGE_MASK);
	if (!pa) {
		pr_err("wind: ttbr1 root pa = 0\n");
		return -EINVAL;
	}
	for (lv = levels - 1; lv >= 0; lv--) {
		pteval_t *entry;
		m = wind_map_phys(pa, PAGE_SIZE);
		if (!m.addr) {
			pr_err("wind: force_rw lv%d map %pa failed\n", lv, &pa);
			return -EINVAL;
		}
		entry = (pteval_t *)m.addr + wind_lidx(va, lv);
		val = READ_ONCE(*entry);
		wind_unmap_phys(&m);
		type = val & 0x3;
		if (!val) {
			pr_err("wind: force_rw lv%d none va=%lx idx=%lu (levels=%d)\n",
			       lv, va, wind_lidx(va, lv), levels);
			return -EINVAL;
		}
		if (lv == 0) {
			if (type != 0x3) {
				pr_err("wind: force_rw pte bad va=%lx val=%llx\n",
				       va, (unsigned long long)val);
				return -EINVAL;
			}
			if (!(val & WIND_PTE_AF)) {
				pr_err("wind: force_rw pte AF=0 va=%lx val=%llx\n",
				       va, (unsigned long long)val);
				return -EINVAL;
			}
			*leaf_block = false;
			*leaf_val = val;
			return 0;
		}
		if (type == 0x1) {
			if (!(val & WIND_PTE_AF)) {
				pr_err("wind: force_rw lv%d block AF=0 va=%lx val=%llx\n",
				       lv, va, (unsigned long long)val);
				return -EINVAL;
			}
			*leaf_block = true;
			*leaf_val = val;
			return 0;
		}
		if (type != 0x3) {
			pr_err("wind: force_rw lv%d bad va=%lx val=%llx\n",
			       lv, va, (unsigned long long)val);
			return -EINVAL;
		}
		pa = (phys_addr_t)(val & PHYS_MASK & (s32)PAGE_MASK);
		if (!IS_ALIGNED(pa, PAGE_SIZE) || !pa) {
			pr_err("wind: force_rw lv%d table pa bad %llx\n",
			       lv, (unsigned long long)pa);
			return -EINVAL;
		}
	}
	return -EINVAL;
}
static int wind_kpage_patch(unsigned long va, bool writable, int levels)
{
	const pteval_t AP_RO = (pteval_t)1 << 7;
	struct wind_phys_map m;
	phys_addr_t pa;
	pteval_t val;
	int lv;
	pa = (phys_addr_t)(read_sysreg(ttbr1_el1) & PHYS_MASK & (s32)PAGE_MASK);
	for (lv = levels - 1; lv >= 0; lv--) {
		pteval_t *entry;
		pteval_t type;
		m = wind_map_phys(pa, PAGE_SIZE);
		if (!m.addr)
			return -EINVAL;
		entry = (pteval_t *)m.addr + wind_lidx(va, lv);
		val = READ_ONCE(*entry);
		type = val & 0x3;
		if (lv == 0 || type == 0x1) {
			pteval_t new = writable ? (val & ~AP_RO) : (val | AP_RO);
			WRITE_ONCE(*entry, new);
			wind_unmap_phys(&m);
			wind_flush_tlb_va(va);
			return 0;
		}
		if (type != 0x3) {
			wind_unmap_phys(&m);
			return -EINVAL;
		}
		pa = (phys_addr_t)(val & PHYS_MASK & (s32)PAGE_MASK);
		wind_unmap_phys(&m);
	}
	return -EINVAL;
}
int wind_force_kernel_page_rw(unsigned long va, bool writable)
{
	const pteval_t PXN = (pteval_t)1 << 53;
	const pteval_t UXN = (pteval_t)1 << 54;
	bool leaf_block = false;
	pteval_t leaf_val = 0;
	int ret, levels;
	va &= PAGE_MASK;
	levels = wind_pgtable_levels();
	ret = wind_kpage_validate(va, levels, &leaf_block, &leaf_val);
	if (ret)
		return ret;
	if (leaf_block) {
		bool nx = (leaf_val & PXN) && (leaf_val & UXN);
		if (!nx && !allow_block_patch) {
			pr_err("wind: block 叶子是可执行段, 拒绝改写 (val=%llx)\n",
			       (unsigned long long)leaf_val);
			return -EINVAL;
		}
		if (!allow_block_patch)
			pr_info("wind: block 叶子 NX 数据段, 整块 2MB 临时开放 (val=%llx)\n",
				(unsigned long long)leaf_val);
	}
	ret = wind_kpage_patch(va, writable, levels);
	if (ret == 0) {
		static bool wind_lv_ok;
		if (!wind_lv_ok) {
			wind_lv_ok = true;
			pr_info("wind: kernel pgtables = %d level(s), leaf %s\n",
				levels, leaf_block ? "block" : "page");
		}
		{
			bool is_ro = false;
			if (wind_kernel_page_ro_state(va, &is_ro) == 0 &&
			    is_ro == writable) {
				pr_err("wind: force_rw va=%lx 未生效 (writable=%d is_ro=%d)\n",
				       va, (int)writable, (int)is_ro);
				return -EPERM;
			}
		}
	}
	return ret;
}
int wind_kernel_page_ro_state(unsigned long va, bool *is_ro)
{
	const pteval_t AP_RO = (pteval_t)1 << 7;
	struct wind_phys_map m;
	phys_addr_t pa;
	pteval_t val, leaf_val = 0;
	bool leaf_block = false;
	int lv, levels, ret;
	if (!is_ro)
		return -EINVAL;
	va &= PAGE_MASK;
	levels = wind_pgtable_levels();
	ret = wind_kpage_validate(va, levels, &leaf_block, &leaf_val);
	if (ret)
		return ret;
	pa = (phys_addr_t)(read_sysreg(ttbr1_el1) & PHYS_MASK & (s32)PAGE_MASK);
	for (lv = levels - 1; lv >= 0; lv--) {
		pteval_t *entry;
		pteval_t type;
		m = wind_map_phys(pa, PAGE_SIZE);
		if (!m.addr)
			return -EINVAL;
		entry = (pteval_t *)m.addr + wind_lidx(va, lv);
		val = READ_ONCE(*entry);
		wind_unmap_phys(&m);
		type = val & 0x3;
		if (lv == 0 || type == 0x1) {
			*is_ro = !!(val & AP_RO);
			return 0;
		}
		pa = (phys_addr_t)(val & PHYS_MASK & (s32)PAGE_MASK);
	}
	return -EINVAL;
}
int wind_va_to_pa(unsigned long va, phys_addr_t *pa_out)
{
	phys_addr_t pa;
	pteval_t leaf_val = 0;
	bool leaf_block = false;
	int levels, ret;
	if (!pa_out)
		return -EINVAL;
	levels = wind_pgtable_levels();
	ret = wind_kpage_validate(va, levels, &leaf_block, &leaf_val);
	if (ret)
		return ret;
	if (leaf_block) {
		pr_err("wind: va_to_pa block leaf 不支持 va=%lx\n", va);
		return -ERANGE;
	}
	pa = (phys_addr_t)(leaf_val & PHYS_MASK & (s32)PAGE_MASK);
	pa += va & ~PAGE_MASK;
	*pa_out = pa;
	return 0;
}
int wind_patch_kernel_text(unsigned long va, const void *buf, size_t len)
{
	unsigned long off = va & ~PAGE_MASK;
	const u8 *src = (const u8 *)buf;
	if (!buf || !len)
		return -EINVAL;
	while (len) {
		struct wind_phys_map m;
		phys_addr_t pa;
		unsigned long page_va = va & PAGE_MASK;
		size_t chunk = min((size_t)len, (size_t)(PAGE_SIZE - off));
		if (wind_va_to_pa(page_va, &pa))
			return -EFAULT;
		m = wind_map_phys(pa, PAGE_SIZE);
		if (!m.addr) {
			pr_err("wind: patch map pa=%pa failed va=%lx\n",
			       &pa, va);
			return -ENOMEM;
		}
		memcpy((u8 *)m.addr + off, src, chunk);
		wind_unmap_phys(&m);
		wind_flush_kernel_code((void *)page_va, PAGE_SIZE);
		off = 0;
		va += chunk;
		src += chunk;
		len -= chunk;
	}
	return 0;
}
pteval_t wind_shadow_pte_get(struct mm_struct *mm, unsigned long va, int *err)
{
	struct wind_phys_map m = { .area = NULL, .addr = NULL };
	pte_t *pte;
	pteval_t val = 0;
	if (err)
		*err = -EINVAL;
	if (!mm)
		return 0;
	pte = wind_mm_pte_locate(mm, va, &m);
	if (!pte)
		return 0;
	val = pte_val(wind_ptep_get(pte));
	wind_unmap_phys(&m);
	if (err)
		*err = 0;
	return val;
}
int wind_shadow_pte_set(struct mm_struct *mm, unsigned long va, pteval_t mask, pteval_t val)
{
	struct wind_phys_map m = { .area = NULL, .addr = NULL };
	pte_t *pte;
	pteval_t old, new;
	if (!mm)
		return -EINVAL;
	pte = wind_mm_pte_locate(mm, va, &m);
	if (!pte)
		return -EINVAL;
	old = pte_val(wind_ptep_get(pte));
	new = (old & ~mask) | (val & mask);
	WRITE_ONCE(*(pteval_t *)pte, new);
	asm volatile("dsb ishst\n"
		     "\ttlbi vaae1is, %0\n"
		     "\ttlbi vale1is, %0\n"
		     "\tdsb ish\n"
		     "\tisb\n"
		     : : "r" ((va & PAGE_MASK) >> PAGE_SHIFT) : "memory");
	wind_unmap_phys(&m);
	return 0;
}
static void wind_flush_code_range(void *kaddr, size_t len)
{
	unsigned long a = (unsigned long)kaddr & ~63UL;
	unsigned long end = ((unsigned long)kaddr + len + 63UL) & ~63UL;
	unsigned long p;
	for (p = a; p < end; p += 64)
		asm volatile("dc cvau, %0" : : "r"(p) : "memory");
	asm volatile("dsb ish" : : : "memory");
	for (p = a; p < end; p += 64)
		asm volatile("ic ivau, %0" : : "r"(p) : "memory");
	asm volatile("dsb ish\n\tisb" : : : "memory");
}
void wind_flush_kernel_code(void *kaddr, size_t len)
{
	unsigned long a = (unsigned long)kaddr & ~63UL;
	unsigned long end = ((unsigned long)kaddr + len + 63UL) & ~63UL;
	unsigned long p;
	for (p = a; p < end; p += 64)
		asm volatile("dc cvau, %0" : : "r"(p) : "memory");
	asm volatile("dsb ish" : : : "memory");
	asm volatile("ic ialluis" : : : "memory");
	asm volatile("dsb ish" : : : "memory");
	asm volatile("isb" : : : "memory");
}
int wind_patch_process_code(struct mm_struct *mm, unsigned long va,
			    const void *buf, size_t len)
{
	struct page *page = NULL;
	unsigned long off = va & (PAGE_SIZE - 1);
	void *k;
	long got;
	if (!mm || !buf || !len || off + len > PAGE_SIZE)
		return -EINVAL;
	got = kh_get_user_pages_remote(mm, va & PAGE_MASK, 1, FOLL_WRITE, &page);
	if (got != 1 || !page)
		return got < 0 ? (int)got : -EFAULT;
	k = kmap_local_page(page);
	memcpy((u8 *)k + off, buf, len);
	wind_flush_code_range((u8 *)k + off, len);
	kunmap_local(k);
	set_page_dirty_lock(page);
	kh_put_page(page);
	return 0;
}
struct wind_remote_map_req {
	struct work_struct work;
	struct completion done;
	struct mm_struct *mm;
	unsigned long hint;
	unsigned long len;
	unsigned long addr;
	int unmap;
	int ret;
};
static void wind_remote_map_work(struct work_struct *work)
{
	struct wind_remote_map_req *r = container_of(work, struct wind_remote_map_req, work);
	if (!r->mm) {
		r->ret = -EINVAL;
		complete(&r->done);
		return;
	}
	if (wind_kthread_use_mm(r->mm) != 0) {
		r->ret = -EOPNOTSUPP;
		complete(&r->done);
		return;
	}
	if (r->unmap) {
		r->ret = wind_vm_munmap(r->addr, r->len);
	} else {
		unsigned long a = wind_vm_mmap(NULL, r->hint, r->len,
					  PROT_READ | PROT_WRITE | PROT_EXEC,
					  MAP_PRIVATE | MAP_ANONYMOUS |
					  MAP_FIXED_NOREPLACE, 0);
		if (IS_ERR_VALUE(a)) {
			r->addr = 0;
			r->ret = (int)a;
		} else {
			r->addr = a;
			r->ret = 0;
		}
	}
	wind_kthread_unuse_mm(r->mm);
	complete(&r->done);
}
static int wind_remote_map(struct mm_struct *mm, unsigned long hint,
			   unsigned long len, int unmap, unsigned long *addr)
{
	struct wind_remote_map_req r;
	memset(&r, 0, sizeof(r));
	INIT_WORK(&r.work, wind_remote_map_work);
	init_completion(&r.done);
	r.mm = mm;
	r.hint = hint & PAGE_MASK;
	r.len = PAGE_ALIGN(len);
	r.unmap = unmap;
	r.addr = addr ? (*addr & PAGE_MASK) : 0;
	schedule_work(&r.work);
	wait_for_completion(&r.done);
	if (r.ret)
		return r.ret;
	if (addr && !unmap)
		*addr = r.addr;
	return 0;
}
unsigned long wind_map_exec_page_in(struct mm_struct *mm, unsigned long hint)
{
	unsigned long cand, got = 0;
	int i;
	if (!mm || !mmget_not_zero(mm))
		return 0;
	for (i = 0; i < 8; i++) {
		cand = (hint & ~((1UL << 21) - 1)) + ((unsigned long)(i + 1) << 21);
		if (wind_remote_map(mm, cand, PAGE_SIZE, 0, &got) == 0 && got)
			goto out;
	}
	if (wind_remote_map(mm, 0, PAGE_SIZE, 0, &got) != 0)
		got = 0;
	if (got) {
		unsigned long d = got > hint ? got - hint : hint - got;
		if (d >= (1UL << 27)) {
			unsigned long tmp = got;
			wind_remote_map(mm, tmp, PAGE_SIZE, 1, &tmp);
			got = 0;
		}
	}
out:
	wind_mmput(mm);
	return got;
}
int wind_unmap_in(struct mm_struct *mm, unsigned long addr, unsigned long len)
{
	int ret;
	if (!mm || !addr)
		return -EINVAL;
	if (!mmget_not_zero(mm))
		return -ESRCH;
	ret = wind_remote_map(mm, addr, len, 1, &addr);
	wind_mmput(mm);
	return ret;
}
int wind_pte_pin(struct mm_struct *mm, unsigned long va, struct wind_pte_pin *pin)
{
	pte_t *pte;
	if (!mm || !pin)
		return -EINVAL;
	memset(pin, 0, sizeof(*pin));
	pte = wind_mm_pte_locate(mm, va, &pin->map);
	if (!pte)
		return -EFAULT;
	pin->pte = (pteval_t *)pte;
	pin->valid = true;
	return 0;
}
void wind_pte_unpin(struct wind_pte_pin *pin)
{
	if (!pin || !pin->valid)
		return;
	wind_unmap_phys(&pin->map);
	pin->pte = NULL;
	pin->valid = false;
}
pteval_t wind_pte_pin_get(struct wind_pte_pin *pin)
{
	if (!pin || !pin->valid)
		return 0;
	return READ_ONCE(*pin->pte);
}
void wind_pte_pin_write(struct wind_pte_pin *pin, unsigned long va,
			pteval_t mask, pteval_t val)
{
	pteval_t old, new;
	if (!pin || !pin->valid)
		return;
	old = READ_ONCE(*pin->pte);
	new = (old & ~mask) | (val & mask);
	WRITE_ONCE(*pin->pte, new);
	asm volatile("dsb ishst\n"
		     "\ttlbi vaae1is, %0\n"
		     "\ttlbi vale1is, %0\n"
		     "\tdsb ish\n"
		     "\tisb\n"
		     : : "r" ((va & PAGE_MASK) >> PAGE_SHIFT) : "memory");
}
void wind_flush_code(void *kaddr, size_t len)
{
	wind_flush_code_range(kaddr, len);
}
int wind_shadow_attach(struct mm_struct *mm, unsigned long va, struct wind_shadow *sh)
{
	struct page *sp;
	pteval_t old, new;
	void *src;
	long got;
	if (!mm || !sh)
		return -EINVAL;
	memset(sh, 0, sizeof(*sh));
	if (wind_pte_pin(mm, va, &sh->pin) != 0)
		return -EFAULT;
	old = wind_pte_pin_get(&sh->pin);
	if (old & PTE_CONT) {
		wind_pte_unpin(&sh->pin);
		return -EOPNOTSUPP;
	}
	got = kh_get_user_pages_remote(mm, va & PAGE_MASK, 1, 0, &sh->orig);
	if (got != 1 || !sh->orig) {
		wind_pte_unpin(&sh->pin);
		return got < 0 ? (int)got : -EFAULT;
	}
	sp = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!sp) {
		kh_put_page(sh->orig);
		wind_pte_unpin(&sh->pin);
		return -ENOMEM;
	}
	src = kmap_local_page(sh->orig);
	memcpy(page_address(sp), src, PAGE_SIZE);
	kunmap_local(src);
	flush_dcache_page(sp);
	new = (old & ~KH_PTE_PA_MASK) | KH_PHYS_TO_PTE(page_to_phys(sp));
	new |= PTE_AF;
	wind_pte_pin_write(&sh->pin, va, ~(pteval_t)0, new);
	sh->page = sp;
	sh->saved = old;
	sh->kva = page_address(sp);
	sh->remapped = true;
	sh->exec_ok = !(old & PTE_UXN);
	return 0;
}
int wind_shadow_detach(struct mm_struct *mm, unsigned long va, struct wind_shadow *sh)
{
	if (!sh || !sh->remapped)
		return -EINVAL;
	wind_pte_pin_write(&sh->pin, va, ~(pteval_t)0, sh->saved);
	wind_pte_unpin(&sh->pin);
	if (sh->orig)
		kh_put_page(sh->orig);
	if (sh->page)
		__free_pages(sh->page, 0);
	memset(sh, 0, sizeof(*sh));
	return 0;
}
static bool wind_va_nofault_xfer(uintptr_t va, void *buf, size_t size, bool write)
{
	if (write)
		return wind_copy_to_user_nofault((void __user *)va, buf, size) == 0;
	return wind_copy_from_user_nofault(buf, (const void __user *)va, size) == 0;
}
static bool wind_process_va_xfer(struct mm_struct *mm, uintptr_t va,
				 void *buf, size_t size, bool write)
{
	uintptr_t cur = va;
	char *b = buf;
	size_t left = size;
	if (!mm || !buf)
		return false;
	if (in_atomic() || irqs_disabled()) {
		if (mm != current->mm)
			return false;
		return wind_va_nofault_xfer(cur, b, left, write);
	}
	while (left)
	{
		phys_addr_t pa;
		size_t off, chunk;
		struct wind_phys_map m;
		pa = translate_linear_address(mm, cur);
		if (!pa)
			return false;
		pa &= PAGE_MASK;
		off = cur & (PAGE_SIZE - 1);
		chunk = PAGE_SIZE - off;
		if (chunk > left)
			chunk = left;
		m = wind_map_phys(pa, PAGE_SIZE);
		if (!m.addr)
			return false;
		if (write)
			memcpy((char *)m.addr + off, b, chunk);
		else
			memcpy(b, (char *)m.addr + off, chunk);
		wind_unmap_phys(&m);
		b += chunk;
		cur += chunk;
		left -= chunk;
	}
	return true;
}
bool wind_read_process_va(struct mm_struct *mm, uintptr_t va, void *buf, size_t size)
{
	if (!mm || !buf)
		return false;
	return wind_process_va_xfer(mm, va, buf, size, false);
}
bool wind_write_process_va(struct mm_struct *mm, uintptr_t va, const void *buf, size_t size)
{
	if (!mm || !buf)
		return false;
	return wind_process_va_xfer(mm, va, (void *)buf, size, true);
}
#define WIND_MAP_SLOTS 1024
#define WIND_MAP_TTL   (3 * HZ)
struct wind_map_slot {
	phys_addr_t pa;
	struct vm_struct *area;
	void *addr;
	unsigned long stamp;
};
static bool map_cache = true;
module_param(map_cache, bool, 0644);
MODULE_PARM_DESC(map_cache, "1=复用单页映射(默认, 快) 0=每次读重新映射(旧行为, 慢)");
static struct wind_map_slot g_map_slots[WIND_MAP_SLOTS];
static DEFINE_MUTEX(g_map_mutex);
static atomic64_t g_stat_reads = ATOMIC64_INIT(0);
static atomic64_t g_stat_hits = ATOMIC64_INIT(0);
static atomic64_t g_stat_misses = ATOMIC64_INIT(0);
static atomic64_t g_stat_evicts = ATOMIC64_INIT(0);
static void wind_slot_free(struct wind_map_slot *s)
{
	if (s->area)
		wind_vunmap(s->addr, s->area);
	memset(s, 0, sizeof(*s));
}
void wind_map_cache_purge(void)
{
	int i;
	wind_tr_cache_purge();
	mutex_lock(&g_map_mutex);
	for (i = 0; i < WIND_MAP_SLOTS; i++)
		wind_slot_free(&g_map_slots[i]);
	mutex_unlock(&g_map_mutex);
}
void wind_map_cache_get_stats(struct wind_map_stats *out)
{
	int i, used = 0;
	if (!out)
		return;
	mutex_lock(&g_map_mutex);
	for (i = 0; i < WIND_MAP_SLOTS; i++)
		if (g_map_slots[i].area)
			used++;
	mutex_unlock(&g_map_mutex);
	out->reads = (uint64_t)atomic64_read(&g_stat_reads);
	out->hits = (uint64_t)atomic64_read(&g_stat_hits);
	out->misses = (uint64_t)atomic64_read(&g_stat_misses);
	out->evicts = (uint64_t)atomic64_read(&g_stat_evicts);
	out->cached = (uint64_t)used;
#ifdef WIND_HAVE_TR_STATS
	out->tr_hits = (uint64_t)atomic64_read(&g_stat_tr_hits);
	out->tr_misses = (uint64_t)atomic64_read(&g_stat_tr_misses);
#endif
}
static struct wind_map_slot *wind_slot_of(phys_addr_t pa_page)
{
	return &g_map_slots[(pa_page >> PAGE_SHIFT) & (WIND_MAP_SLOTS - 1)];
}
static void *wind_slot_lookup_locked(phys_addr_t pa_page)
{
	unsigned long now = jiffies;
	struct wind_map_slot *s = wind_slot_of(pa_page);
	struct wind_phys_map m;
	if (s->area) {
		if (s->pa == pa_page && !time_after(now, s->stamp + WIND_MAP_TTL)) {
			s->stamp = now;
			atomic64_inc(&g_stat_hits);
			return s->addr;
		}
		wind_slot_free(s);
		atomic64_inc(&g_stat_evicts);
	}
	m = wind_map_phys(pa_page, PAGE_SIZE);
	atomic64_inc(&g_stat_misses);
	if (!m.addr)
		return NULL;
	s->pa = pa_page;
	s->area = m.area;
	s->addr = m.addr;
	s->stamp = now;
	return s->addr;
}
/* 只在原子上下文用: 命中已有缓存才返回, 绝不分配(分配会睡) */
static void *wind_slot_peek_locked(phys_addr_t pa_page)
{
	unsigned long now = jiffies;
	struct wind_map_slot *s = wind_slot_of(pa_page);

	if (s->area && s->pa == pa_page && !time_after(now, s->stamp + WIND_MAP_TTL)) {
		s->stamp = now;
		atomic64_inc(&g_stat_hits);
		return s->addr;
	}
	return NULL;
}
/*
 * 页表页也走上面这个 map_cache: 以前 wind_mm_pte_locate_at() 每往下走一层
 * 都要 wind_map_phys(页表页), 一次 4KB 读要两次 vmap + 建页表 + TLB,
 * 大范围读基本全花在建映射上。页表页必然是 RAM(前面 pfn_valid 保证),
 * 所以复用缓存里的 kva 是安全的; 命中时整个遍历只剩几次内存读。
 * 这些函数都在 g_map_mutex 里取指针, 返回前已经释放, 调用方拿不到野指针。
 */
static pteval_t *wind_walk_pte_ptr_locked(struct mm_struct *mm, unsigned long va,
					  bool atomic, int *err)
{
	pgd_t *pgd;
	phys_addr_t pa;
	pteval_t val, *entry;
	void *kva;
	int levels, lv;

	if (err)
		*err = -EINVAL;
	if (!mm)
		return NULL;
	levels = wind_pgtable_levels();
	pgd = wind_mm_pgd(mm);
	if (!pgd)
		return NULL;
	va &= PAGE_MASK;
	val = pgd_val(pgd[wind_lidx(va, levels - 1)]);
	if (!val || (val & 0x3) != 0x3)
		return NULL;
	pa = (phys_addr_t)(val & PHYS_MASK & (s32)PAGE_MASK);
	if (!pa || !IS_ALIGNED(pa, PAGE_SIZE))
		return NULL;
	for (lv = levels - 2; lv >= 0; lv--) {
		if (!wind_pa_is_ram(pa))
			return NULL;
		kva = atomic ? wind_slot_peek_locked(pa) : wind_slot_lookup_locked(pa);
		if (!kva)
			return NULL;
		entry = (pteval_t *)kva + wind_lidx(va, lv);
		val = READ_ONCE(*entry);
		if (lv == 0) {
			if (err)
				*err = 0;
			return entry;
		}
		if (!val || (val & 0x3) != 0x3)
			return NULL;
		pa = (phys_addr_t)(val & PHYS_MASK & (s32)PAGE_MASK);
		if (!pa || !IS_ALIGNED(pa, PAGE_SIZE))
			return NULL;
	}
	return NULL;
}
u64 wind_pte_read_cached(struct mm_struct *mm, unsigned long va, int *err)
{
	pteval_t *p;
	u64 v = 0;

	if (err)
		*err = -EINVAL;
	if (!mm)
		return 0;
	if (!mutex_trylock(&g_map_mutex))
		return 0;		/* 拿不到缓存锁: 让调用方走慢路径 */
	p = wind_walk_pte_ptr_locked(mm, va, in_atomic() || irqs_disabled(), err);
	if (p)
		v = READ_ONCE(*p);
	mutex_unlock(&g_map_mutex);
	return v;
}
int wind_pte_write_cached(struct mm_struct *mm, unsigned long va, pteval_t mask,
			  pteval_t val)
{
	pteval_t *p, old;
	int err = -EINVAL;

	if (!mm)
		return -EINVAL;
	if (!mutex_trylock(&g_map_mutex))
		return -EAGAIN;
	p = wind_walk_pte_ptr_locked(mm, va, in_atomic() || irqs_disabled(), &err);
	if (!p) {
		mutex_unlock(&g_map_mutex);
		return -ENOENT;
	}
	old = READ_ONCE(*p);
	WRITE_ONCE(*p, (old & ~mask) | (val & mask));
	mutex_unlock(&g_map_mutex);
	asm volatile("dsb ishst\n"
		     "\ttlbi vaae1is, %0\n"
		     "\ttlbi vale1is, %0\n"
		     "\tdsb ish\n"
		     "\tisb\n"
		     : : "r" ((va & PAGE_MASK) >> PAGE_SHIFT) : "memory");
	return 0;
}
/* 整页缓存读: 以前只肯走 <=32 字节的 tmp 拷贝, 每页都要 ioremap 一次,
 * 大范围读的速度就死在建/拆映射上。现在直接把缓存里的 kva 拷给用户,
 * 命中就是一次哈希 + 一次 copy_to_user。 */
static bool wind_read_cached_page(phys_addr_t pa_page, size_t off,
				  void __user *buffer, size_t size, bool safe)
{
	void *kva;
	bool ok = false;
	if (!map_cache || in_atomic() || irqs_disabled())
		return false;
	if (off + size > PAGE_SIZE)
		return false;
	if (!mutex_trylock(&g_map_mutex))
		return false;
	kva = wind_slot_lookup_locked(pa_page);
	if (kva) {
		if (safe)
			kh_dcache_clean_inval_poc((char *)kva + off, size);
		ok = copy_to_user(buffer, (char *)kva + off, size) == 0;
	}
	mutex_unlock(&g_map_mutex);
	return ok;
}
/* 写方向同理: 命中缓存就不 ioremap */
static bool wind_write_cached_page(phys_addr_t pa_page, size_t off,
				   const void __user *buffer, size_t size)
{
	void *kva;
	bool ok = false;
	if (!map_cache || in_atomic() || irqs_disabled())
		return false;
	if (off + size > PAGE_SIZE)
		return false;
	if (!mutex_trylock(&g_map_mutex))
		return false;
	kva = wind_slot_lookup_locked(pa_page);
	if (kva) {
		ok = copy_from_user((char *)kva + off, buffer, size) == 0;
		if (ok)
			kh_flush_dcache((char *)kva + off, size);
	}
	mutex_unlock(&g_map_mutex);
	return ok;
}
static bool read_physical_direct(phys_addr_t pa, void __user *buffer, size_t size)
{
	phys_addr_t base = pa & PAGE_MASK;
	size_t off = (size_t)(pa - base);
	struct wind_phys_map m;
	atomic64_inc(&g_stat_reads);
	if (off + size <= PAGE_SIZE && wind_read_cached_page(base, off, buffer, size, false))
		return true;
	m = wind_map_phys(base, PAGE_ALIGN(off + size));
	if (!m.addr)
		return false;
	if (copy_to_user(buffer, (char *)m.addr + off, size)) {
		wind_unmap_phys(&m);
		return false;
	}
	wind_unmap_phys(&m);
	return true;
}
static bool write_physical_direct(phys_addr_t pa, const void __user *buffer, size_t size)
{
	phys_addr_t base = pa & PAGE_MASK;
	size_t off = (size_t)(pa - base);
	struct wind_phys_map m;
	if (off + size <= PAGE_SIZE && wind_write_cached_page(base, off, buffer, size))
		return true;
	m = wind_map_phys(base, PAGE_ALIGN(off + size));
	if (!m.addr)
		return false;
	if (copy_from_user((char *)m.addr + off, buffer, size)) {
		wind_unmap_phys(&m);
		return false;
	}
	kh_flush_dcache((char *)m.addr + off, size);
	wind_unmap_phys(&m);
	return true;
}
static bool read_physical_nocache(phys_addr_t pa, void __user *buffer, size_t size)
{
	phys_addr_t base = pa & PAGE_MASK;
	size_t off = (size_t)(pa - base);
	struct wind_phys_map m;
	atomic64_inc(&g_stat_reads);
	if (off + size <= PAGE_SIZE && wind_read_cached_page(base, off, buffer, size, true))
		return true;
	m = wind_map_phys(base, PAGE_ALIGN(off + size));
	if (!m.addr)
		return false;
	kh_dcache_clean_inval_poc((char *)m.addr + off, size);
	if (copy_to_user(buffer, (char *)m.addr + off, size)) {
		wind_unmap_phys(&m);
		return false;
	}
	wind_unmap_phys(&m);
	return true;
}
static bool write_physical_nocache(phys_addr_t pa, const void __user *buffer, size_t size)
{
	phys_addr_t base = pa & PAGE_MASK;
	size_t off = (size_t)(pa - base);
	struct wind_phys_map m;
	if (off + size <= PAGE_SIZE && wind_write_cached_page(base, off, buffer, size))
		return true;
	m = wind_map_phys(base, PAGE_ALIGN(off + size));
	if (!m.addr)
		return false;
	if (copy_from_user((char *)m.addr + off, buffer, size)) {
		wind_unmap_phys(&m);
		return false;
	}
	kh_flush_dcache((char *)m.addr + off, size);
	wind_unmap_phys(&m);
	return true;
}
bool read_physical_address(phys_addr_t pa, void __user *buffer, size_t size, int mode)
{
	if (mode == MODE_SAFE)
		return read_physical_nocache(pa, buffer, size);
	return read_physical_direct(pa, buffer, size);
}
bool write_physical_address(phys_addr_t pa, const void __user *buffer, size_t size, int mode)
{
	if (mode == MODE_SAFE)
		return write_physical_nocache(pa, buffer, size);
	return write_physical_direct(pa, buffer, size);
}
static struct mm_struct *session_get_mm(struct driver_session *sess)
{
	if (!sess || !sess->task)
		return NULL;
	return kh_get_task_mm(sess->task);
}
static bool __read_mm(struct mm_struct *mm, uintptr_t addr, void __user *buffer, size_t size, int mode)
{
	if (!mm || !buffer || !size)
		return false;
	/* 长度不设上限: 循环每轮至少前进 1 字节, 翻译失败立刻退出,
	 * 所以再大的 size 也只跑到目标映射边界为止。只挡地址回绕。 */
	if (addr + size < addr)
		return false;
	/* 持目标 mmap_lock: 不持的话目标 munmap/退出时页表页会被释放并
	 * 复用, 我们就会把别人的数据当 PTE 解出一个随机物理页再读写 ——
	 * 这就是"跨进程一跑就崩"的来源。 */
	kh_mmap_read_lock(mm);
	while (size > 0)
	{
		phys_addr_t pa;
		size_t chunk;
		pa = translate_linear_address(mm, addr);
		if (!pa)
		{
			wind_xfer_note(1, addr, 0, size, -ENOENT);
			if (wind_tracing())
				pr_info("wind: rd va=%lx 翻译失败\n", (unsigned long)addr);
			break;
		}
		chunk = min(size, (size_t)(PAGE_SIZE - (addr & (PAGE_SIZE - 1))));
		if (wind_tracing())
			pr_info("wind: rd va=%lx -> pa=%llx chunk=%zu\n",
				(unsigned long)addr, (unsigned long long)pa, chunk);
		wind_xfer_note(1, addr, pa, chunk, 0);
		if (!read_physical_address(pa, buffer, chunk, mode)) {
			wind_xfer_note(1, addr, pa, chunk, -EIO);
			break;
		}
		addr += chunk;
		buffer += chunk;
		size -= chunk;
	}
	kh_mmap_read_unlock(mm);
	return size == 0;
}
static bool __write_mm(struct mm_struct *mm, uintptr_t addr, const void __user *buffer, size_t size, int mode)
{
	if (!mm || !buffer || !size)
		return false;
	if (addr + size < addr)
		return false;
	kh_mmap_read_lock(mm);
	while (size > 0)
	{
		phys_addr_t pa;
		size_t chunk;
		pa = translate_linear_address(mm, addr);
		if (!pa) {
			wind_xfer_note(2, addr, 0, size, -ENOENT);
			break;
		}
		chunk = min(size, (size_t)(PAGE_SIZE - (addr & (PAGE_SIZE - 1))));
		wind_xfer_note(2, addr, pa, chunk, 0);
		if (!wind_pa_may_write(pa & PAGE_MASK)) {
			wind_xfer_note(2, addr, pa, chunk, -EPERM);
			break;
		}
		if (!write_physical_address(pa, buffer, chunk, mode)) {
			wind_xfer_note(2, addr, pa, chunk, -EIO);
			break;
		}
		addr += chunk;
		buffer += chunk;
		size -= chunk;
	}
	kh_mmap_read_unlock(mm);
	return size == 0;
}
/* 自读: 分块走 kvmalloc, 长度不设上限 */
static bool wind_self_read(uintptr_t src, void __user *dst, size_t size)
{
	void *tmp;
	size_t left = size, chunk;

	if (!size || src + size < src)
		return false;
	atomic64_inc(&g_stat_reads);
	tmp = kvmalloc(min_t(size_t, size, (size_t)WIND_SELF_CHUNK), GFP_KERNEL);
	if (!tmp)
		return false;
	while (left) {
		chunk = min_t(size_t, left, (size_t)WIND_SELF_CHUNK);
		if (copy_from_user(tmp, (void __user *)src, chunk))
			goto fail;
		if (copy_to_user(dst, tmp, chunk))
			goto fail;
		src += chunk;
		dst += chunk;
		left -= chunk;
	}
	kvfree(tmp);
	return true;
fail:
	kvfree(tmp);
	return false;
}
static bool wind_self_write(uintptr_t dst, const void __user *src, size_t size)
{
	void *tmp;
	size_t left = size, chunk;

	if (!size || dst + size < dst)
		return false;
	tmp = kvmalloc(min_t(size_t, size, (size_t)WIND_SELF_CHUNK), GFP_KERNEL);
	if (!tmp)
		return false;
	while (left) {
		chunk = min_t(size_t, left, (size_t)WIND_SELF_CHUNK);
		if (copy_from_user(tmp, src, chunk))
			goto fail;
		if (copy_to_user((void __user *)dst, tmp, chunk))
			goto fail;
		src += chunk;
		dst += chunk;
		left -= chunk;
	}
	kvfree(tmp);
	return true;
fail:
	kvfree(tmp);
	return false;
}
bool read_process_memory(struct driver_session *sess, uintptr_t addr, void __user *buffer, size_t size)
{
	struct mm_struct *mm;
	bool result;
	if (!size)
		return false;
	if (trace_read > 0) {
		int n = atomic_inc_return(&g_trace_seq);
		if (n <= trace_read)
			pr_info("wind: rd#%d va=%lx size=%zu mode=%d\n",
				n, (unsigned long)addr, size, sess ? sess->read_mode : -1);
	}
	if (sess && sess->task && sess->task->mm == current->mm)
		return wind_self_read(addr, buffer, size);
	mm = session_get_mm(sess);
	if (!mm) {
		if (wind_tracing())
			pr_info("wind: rd 取 mm 失败\n");
		return false;
	}
	if (wind_tracing())
		pr_info("wind: rd mm=%px pgd=%px\n", mm, wind_mm_pgd(mm));
	result = __read_mm(mm, addr, buffer, size, sess->read_mode);
	if (wind_tracing())
		pr_info("wind: rd 完成 result=%d\n", (int)result);
	wind_mmput(mm);
	return result;
}
bool write_process_memory(struct driver_session *sess, uintptr_t addr, const void __user *buffer, size_t size)
{
	struct mm_struct *mm;
	bool result;
	if (!size)
		return false;
	if (sess && sess->task && sess->task->mm == current->mm)
		return wind_self_write(addr, buffer, size);
	mm = session_get_mm(sess);
	if (!mm)
		return false;
	result = __write_mm(mm, addr, buffer, size, sess->read_mode);
	wind_mmput(mm);
	return result;
}
long read_process_memory_batch(struct driver_session *sess, PBATCH_REQUEST req)
{
	struct mm_struct *mm;
	uint32_t i;
	long done = 0;
	mm = session_get_mm(sess);
	if (!mm)
		return -ESRCH;
	for (i = 0; i < req->count; i++) {
		PBATCH_ITEM it = &req->items[i];
		if (it->size == 0 || it->buffer == NULL)
			continue;
		if (__read_mm(mm, it->addr, (void __user *)it->buffer, it->size, sess->read_mode))
			done++;
	}
	wind_mmput(mm);
	return done;
}
long write_process_memory_batch(struct driver_session *sess, PBATCH_REQUEST req)
{
	struct mm_struct *mm;
	uint32_t i;
	long done = 0;
	mm = session_get_mm(sess);
	if (!mm)
		return -ESRCH;
	for (i = 0; i < req->count; i++) {
		PBATCH_ITEM it = &req->items[i];
		if (it->size == 0 || it->buffer == NULL)
			continue;
		if (__write_mm(mm, it->addr, (const void __user *)it->buffer, it->size, sess->read_mode))
			done++;
	}
	wind_mmput(mm);
	return done;
}
int mmap_process_memory(struct driver_session *sess, struct vm_area_struct *vma,
                        uintptr_t target_va, size_t length)
{
	struct mm_struct *mm;
	phys_addr_t pa;
	unsigned long off;
	uintptr_t va;
	int ret = 0;
	mm = session_get_mm(sess);
	if (!mm)
		return -ESRCH;
	if (sess->read_mode == MODE_SAFE) {
		wind_mmput(mm);
		return -EOPNOTSUPP;
	}
	va = target_va & PAGE_MASK;
	off = vma->vm_start;
	while (va < target_va + length) {
		pa = translate_linear_address(mm, va);
		if (!pa)
			break;
		pa &= PAGE_MASK;
		if (wind_remap_pfn_range(vma, off, __phys_to_pfn(pa), PAGE_SIZE, vma->vm_page_prot)) {
			ret = -EAGAIN;
			break;
		}
		va += PAGE_SIZE;
		off += PAGE_SIZE;
	}
	wind_mmput(mm);
	return (off > vma->vm_start) ? 0 : ret;
}
struct driver_session *session_create(void)
{
	struct driver_session *sess;
	sess = kzalloc(sizeof(*sess), GFP_KERNEL);
	if (!sess)
		return NULL;
	spin_lock_init(&sess->lock);
	sess->read_mode = MODE_FAST;
	return sess;
}
void session_bind(struct driver_session *sess, pid_t pid)
{
	struct pid *pid_struct;
	struct task_struct *task;
	if (!sess)
		return;
	wind_map_cache_purge();
	if (sess->task) {
		put_task_struct(sess->task);
		sess->task = NULL;
	}
	sess->bound = false;
	pid_struct = find_get_pid(pid);
	if (!pid_struct)
		return;
	rcu_read_lock();
	task = pid_task(pid_struct, PIDTYPE_PID);
	if (task && task->mm)
		get_task_struct(task);
	else
		task = NULL;
	rcu_read_unlock();
	put_pid(pid_struct);
	if (!task)
		return;
	sess->task = task;
	sess->bound = true;
}
void session_destroy(struct driver_session *sess)
{
	if (!sess)
		return;
	if (sess->task) {
		put_task_struct(sess->task);
		sess->task = NULL;
	}
	sess->bound = false;
	wind_map_cache_purge();
	kfree(sess);
}
