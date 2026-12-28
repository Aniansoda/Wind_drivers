#include <linux/module.h>
#include <linux/linkage.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/percpu.h>
#include <linux/atomic.h>
#include <linux/sched.h>
#include <linux/capability.h>
#include <linux/uidgid.h>
#include <linux/ptrace.h>
#include <linux/ktime.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/version.h>
#include <generated/uapi/linux/version.h>
#include "compat.h"
#include "comm.h"
#include "memory.h"
#ifdef WIND_USE_WINDPATCH
#include "windmem.h"
#endif
#include "sym.h"
#include "lic_core.h"
#include "hookch.h"
#include "resolve.h"
#include "windhook.h"

/*
 * 驱动侧不再读取授权串：授权校验只在刷入器（tools/flasher）里做，
 * wind.ko 里不保留任何授权密钥/授权串。
 */
#define PFX "[wind-hook] "


static void hook_log(const char *fmt, ...)
{
	char buf[192];
	va_list ap;
	int n;

	/*
	 * 直接调用内核 printk。
	 * 原来是通过 kallsyms 解析 printk 指针再间接调用 ——
	 * 那条解析路径在这台机器上第一次调用就崩（chan_step=2 必崩），
	 * 而 printk 本来就是模块能直接链接的符号，没必要绕。
	 */
	va_start(ap, fmt);
	n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n > 0)
		printk("%s", buf);
}

static unsigned int g_chan_seen;
static unsigned int g_chan_hit;
static unsigned int g_chan_bad;
static unsigned int g_chan_probe_seen;   /* 权限判定之前就命中探测 fd 的次数 */
static unsigned int g_chan_last_fd;      /* 最后一次进入 hook 时的 fd */
module_param_named(chan_probe_seen, g_chan_probe_seen, uint, 0444);
module_param_named(chan_last_fd, g_chan_last_fd, uint, 0444);
MODULE_PARM_DESC(chan_probe_seen, "只读: 进入 hook 且 fd==0x69F 的次数(权限判定前)");
MODULE_PARM_DESC(chan_last_fd, "只读: 最近一次进入 hook 的 fd");
module_param_named(chan_seen, g_chan_seen, uint, 0444);
module_param_named(chan_hit, g_chan_hit, uint, 0444);
module_param_named(chan_bad, g_chan_bad, uint, 0444);
MODULE_PARM_DESC(chan_seen, "只读: hook 进入次数");
MODULE_PARM_DESC(chan_hit, "只读: 放行到 dispatch 次数");
MODULE_PARM_DESC(chan_bad, "只读: 被拒绝次数");

#ifndef WIND_BUILD_STAMP
#define WIND_BUILD_STAMP "dev"
#endif
static char g_chan_build[40] = WIND_BUILD_STAMP;
module_param_string(chan_build, g_chan_build, sizeof(g_chan_build), 0444);
MODULE_PARM_DESC(chan_build, "只读: 构建时间戳，用于确认刷的是哪一版");

static char g_chan_stage[48] = "boot";
module_param_string(chan_stage, g_chan_stage, sizeof(g_chan_stage), 0444);
MODULE_PARM_DESC(chan_stage, "只读: 初始化阶段标记");

static char g_chan_engine[32] = "init";
module_param_string(chan_engine, g_chan_engine, sizeof(g_chan_engine), 0444);
MODULE_PARM_DESC(chan_engine, "只读: 当前通道引擎 inline / kretprobe / off");

/*
 * 默认 1：默认 0 时 wind_hook_install() 直接返回，一个 hook 都不装，
 * 用户态 probe 必然失败（“加载了但连不上”）。要隔离崩溃时显式给 chan_install=0。
 */
static int chan_install = 1;

/*
 * 通道分级开关：把"一装就崩"切成可验证的几步。
 *   0 完整（默认）
 *   1 进入即返回
 *   2 只解析 ioctl 入口符号后返回
 *   3 定位 sys_call_table 后返回
 */
static int chan_step;

/*
 * 直接由用户态传入符号地址，绕开模块内的 kprobe/kallsyms 解析。
 * root 可以直接 grep /proc/kallsyms 取值，比模块自己去解析更可靠：
 * kprobe 解析出来的指针若非法，第一次调用就会跳飞重启。
 */
static unsigned long sct_addr;
module_param(sct_addr, ulong, 0444);
MODULE_PARM_DESC(sct_addr, "sys_call_table 地址（16 进制）");

static unsigned long ioctl_addr;
module_param(ioctl_addr, ulong, 0444);
MODULE_PARM_DESC(ioctl_addr, "__arm64_sys_ioctl 地址（16 进制）");
module_param_named(chan_step, chan_step, int, 0444);
MODULE_PARM_DESC(chan_step, "0完整 1立即返回 2只解析入口 3只定位表");
module_param_named(chan_install, chan_install, int, 0444);
MODULE_PARM_DESC(chan_install, "0=不安装任何 hook 1=安装通道(默认)");

/*
 * 默认走表钩子（engine 3）：只改 sys_call_table 里的一个函数指针，
 * 属于数据段写入，不碰可执行文本。
 * engine 4/0 的 windhook 会在 __arm64_sys_ioctl(.cfi_jt) 里写跳转，
 * 那是改内核文本 —— 带 Gunyah(EL2) 的机器会被 stage-2 写保护拦下，
 * 因此改为显式指定 hook_engine=4 才启用。
 */
static int hook_engine = 3;
module_param(hook_engine, int, 0644);
MODULE_PARM_DESC(hook_engine,
	"3=改写 sys_call_table(默认,最彻底) 1=仅kretprobe 2=仅内联 0=表->内联->kprobe");

/*
 * 默认关：kretprobe 会在函数入口改内核文本，带 Gunyah(EL2) 的机器会
 * 触发 EL2 故障直接重启。需要时显式 hook_kprobe_fb=1 打开。
 */
static int hook_kprobe_fb = 0;
module_param(hook_kprobe_fb, int, 0644);
MODULE_PARM_DESC(hook_kprobe_fb,
	"1=内联失败自动回退 kretprobe(默认, 保证能连; 会有掉帧) 0=不回退");

static int chan_strict;
module_param(chan_strict, int, 0644);
MODULE_PARM_DESC(chan_strict, "1=只接受带 MAC 的帧(推荐) 0=兼容直呼");

static bool g_on;
static const char *g_engine = "off";
static atomic64_t g_hits = ATOMIC64_INIT(0);
static atomic64_t g_reqs = ATOMIC64_INIT(0);
static atomic64_t g_bad = ATOMIC64_INIT(0);
static u8  g_chan_key[32];
static bool g_chan_key_ok;
static unsigned long g_target;

/*
 * 通道 MAC 的密钥不再由授权串派生（驱动侧授权校验已移除）。
 * 改用固定的握手标签派生：wind.ko 与用户态（user/Wind-对接头文件.h）
 * 用同一套算法，双方无需授权串也能对上同一把密钥。
 * 通道 MAC 只用于防伪造/防重放，与授权本身无关。
 */
static void chan_key_build(void)
{
	/*
	 * 原版通道没有密钥派生这一步，这里改成常量填充：
	 * 去掉 HMAC 之后，level 1 在补丁之前就只剩"读符号地址"一件事，
	 * 便于把崩溃范围压到最小。
	 */
	static const u8 k[32] = {
		0x57,0x49,0x4e,0x44,0x2d,0x43,0x48,0x41,
		0x4e,0x2d,0x56,0x31,0x00,0x01,0x02,0x03,
		0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,
		0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13
	};

	memcpy(g_chan_key, k, sizeof(g_chan_key));
	g_chan_key_ok = true;
}

void wind_hook_stage(const char *s)
{
	strscpy(g_chan_stage, s, sizeof(g_chan_stage));
	/*
	 * 必须真的打出来：卡死重启后 dmesg 会被清空，
	 * 只有崩之前落进 ring buffer 的 printk 才有机会被 pstore/ramoops 保留。
	 * 这里的每一条都是定位崩点的坐标。
	 */
	printk(KERN_ERR "wind: stage=%s\n", s);
}

void wind_hook_chan_key(const u8 **key, unsigned int *len)
{
	if (key) *key = g_chan_key_ok ? g_chan_key : NULL;
	if (len) *len = g_chan_key_ok ? sizeof(g_chan_key) : 0;
}

struct chan_slot {
	u32 tgid;
	u32 last_seq;
	u64 stamp;
};

static struct chan_slot g_chan[16];
static DEFINE_SPINLOCK(g_chan_lock);

static bool chan_replay_ok(u32 tgid, u32 seq)
{
	unsigned long flags;
	int i, victim = 0;
	bool ok = false;

	spin_lock_irqsave(&g_chan_lock, flags);
	for (i = 0; i < ARRAY_SIZE(g_chan); i++) {
		if (g_chan[i].tgid == tgid) {
			if (seq > g_chan[i].last_seq && seq - g_chan[i].last_seq < 4096) {
				g_chan[i].last_seq = seq;
				g_chan[i].stamp = jiffies;
				ok = true;
			}
			goto out;
		}
		if (g_chan[i].stamp < g_chan[victim].stamp)
			victim = i;
	}
	g_chan[victim].tgid = tgid;
	g_chan[victim].last_seq = seq;
	g_chan[victim].stamp = jiffies;
	ok = true;
out:
	spin_unlock_irqrestore(&g_chan_lock, flags);
	return ok;
}

static long chan_call(u32 op, unsigned long arg)
{
	atomic64_inc(&g_hits);

	if (op == WIND_HOOK_PROBE_OP)
		return (long)WIND_CHAN_PROBE_OK;

	atomic64_inc(&g_reqs);
	return wind_dispatch_ioctl(op, arg);
}

static __maybe_unused long chan_frame(unsigned long uptr)
{
	struct wind_chan_frame f;
	u8 calc[32];

	if (!uptr)
		return -EINVAL;
	if (copy_from_user(&f, (void __user *)uptr, sizeof(f)))
		return -EFAULT;
	if (f.magic != WIND_CHAN_MAGIC || f.ver != WIND_CHAN_VER)
		goto bad;

	if (!g_chan_key_ok)
		goto bad;
	lic_hmac_sha256(g_chan_key, sizeof(g_chan_key), (const lic_u8 *)&f,
			WIND_CHAN_FRAME_LEN - WIND_CHAN_MAC_LEN, calc);
	if (memcmp(calc, f.mac, WIND_CHAN_MAC_LEN))
		goto bad;
	if (!chan_replay_ok((u32)current->tgid, f.seq))
		goto bad;

	atomic64_inc(&g_hits);
	atomic64_inc(&g_reqs);
	return wind_dispatch_ioctl(f.op, (unsigned long)f.arg);
bad:
	atomic64_inc(&g_bad);
	return -EPERM;
}

static bool chan_allowed(const struct pt_regs *regs)
{
	unsigned long fd = regs->regs[0];

	WRITE_ONCE(g_chan_seen, READ_ONCE(g_chan_seen) + 1);
	WRITE_ONCE(g_chan_last_fd, (unsigned int)fd);
	if (fd == WIND_RT_FD_PROBE)
		WRITE_ONCE(g_chan_probe_seen, READ_ONCE(g_chan_probe_seen) + 1);
	/* uid_eq 比的是 kuid；非初始 user ns 里会恒假，故同时看 .val 与 cap */
	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID) &&
	    !uid_eq(current_uid(), GLOBAL_ROOT_UID) &&
	    current_euid().val != 0 && current_uid().val != 0 &&
	    !capable(CAP_SYS_ADMIN)) {
		WRITE_ONCE(g_chan_bad, READ_ONCE(g_chan_bad) + 1);
		return false;
	}
	/* RT 方式：fd 直接编码操作码（基址 0x5A0，避免与原版的 0x259 冲突） */
	if (fd < WIND_RT_FD_BASE || fd > WIND_RT_FD_LAST)
		return false;
	WRITE_ONCE(g_chan_hit, READ_ONCE(g_chan_hit) + 1);
	return true;
}

static long chan_dispatch(const struct pt_regs *regs)
{
	struct wind_ioctl_hdr h;
	unsigned long fd = regs->regs[0];
	void __user *uptr = (void __user *)regs->regs[1];
	unsigned int idx;
	unsigned int op;

	idx = (unsigned int)(fd - WIND_RT_FD_BASE);
	op = (unsigned int)WIND_OP_BASE | idx;

	if (op == WIND_HOOK_PROBE_OP)
		return (long)WIND_CHAN_PROBE_OK;

	if (!uptr)
		return -EFAULT;
	if (copy_from_user(&h, uptr, sizeof(h))) {
		atomic64_inc(&g_bad);
		return -EFAULT;
	}
	return chan_call(op, (unsigned long)h.a);
}

int wind_hook_prctl_c(const struct pt_regs *regs, long *out)
{
	if (!READ_ONCE(g_on))
		return 0;
	if (!chan_allowed(regs))
		return 0;
	*out = chan_dispatch(regs);
	return 1;
}

/* 表钩子：sys_call_table[__NR_ioctl] 直接指向本 shim */
u64 wind_table_orig;

extern char wind_hook_tramp[];
extern char wind_hook_tramp_back[];
extern char wind_hook_shim[];

/*
 * 注意：asm 里不能写 "ldr xN, <symbol>"（字面量加载），它会生成
 * R_AARCH64_LD_PREL_LO19(263)；arm64 模块加载器不支持这个类型，
 * 命中一处就整包拒收，insmod 表现为 Exec format error。
 * 统一改成 adrp + add(:lo12:) + ldr，三者都在支持列表内。
 */
asm(
".pushsection .text\n"
".global wind_hook_shim\n"
".align 4\n"
"wind_hook_shim:\n"
"	.inst	0xd50324df\n"
"	stp	x29, x30, [sp, #-32]!\n"
"	mov	x29, sp\n"
"	add	x1, sp, #16\n"
"	bl	wind_hook_prctl_c\n"
"	cbnz	w0, 1f\n"
"	ldp	x29, x30, [sp], #32\n"
"	b	wind_hook_tramp\n"
"1:\n"
"	ldr	x0, [sp, #16]\n"
"	ldp	x29, x30, [sp], #32\n"
"	ret\n"
".global wind_hook_tramp\n"
".align 4\n"
"wind_hook_tramp:\n"
"	.word 0\n"
"	.word 0\n"
"	.word 0\n"
"	.word 0\n"
"	adrp	x16, wind_hook_tramp_back\n"
"	add	x16, x16, :lo12:wind_hook_tramp_back\n"
"	ldr	x16, [x16]\n"
"	br	x16\n"
".global wind_hook_tramp_back\n"
".align 3\n"
"wind_hook_tramp_back:\n"
"	.quad 0\n"
".popsection\n");

/*
 * 统一走 wind_patch_kernel_text：它负责 stop_machine 串行化 + I-cache 刷新
 * + 按 VA 无效化 TLB + kick_all_cpus_sync（原版的 hook_patch_text 同样四步）。
 * 之前这里自己 memcpy 后只刷 I-cache，漏了 TLB 与跨核同步，
 * 别的核会取到半新半旧的指令流 → 非法指令 → panic 重启。
 */




/*
 * 表项处理函数：纯 C，不做任何汇编 literal 池重定位
 * （之前用 asm shim 会在模块重定位阶段报 overflow in relocation type 273）
 */
/*
 * 必须与 __arm64_sys_ioctl 的原型逐字一致（含 asmlinkage），
 * 否则 CFI 的类型哈希不同，内核经 sys_call_table 间接调用时
 * __cfi_slowpath 判定类型不符 → abort → 卡死重启。
 */
asmlinkage long wind_table_c(const struct pt_regs *regs)
{
	if (READ_ONCE(g_on) && chan_allowed(regs))
		return chan_dispatch(regs);

	if (wind_table_orig)
		return ((long (*)(const struct pt_regs *))wind_table_orig)(regs);
	return -ENOSYS;
}

static unsigned long g_sct_slot;   /* &sys_call_table[__NR_ioctl] */
static unsigned long g_sct_orig;

#ifndef __NR_ioctl
#define __NR_ioctl 29
#endif

static int table_patch_write(unsigned long slot, unsigned long val);

static int table_install(void)
{
	unsigned long sct;
	unsigned long slot;
	unsigned long shim = (unsigned long)wind_table_c;
	int r;

	sct = READ_ONCE(sct_addr);
	if (!sct)
		sct = wind_kallsyms_lookup_name("sys_call_table");
	if (!sct) {
		hook_log(PFX "取不到 sys_call_table（可改用 sct_addr=0x...）\n");
		return -ENOENT;
	}
	slot = sct + (unsigned long)__NR_ioctl * sizeof(unsigned long);
	g_sct_orig = *(unsigned long *)slot;
	if (!g_sct_orig) {
		hook_log(PFX "sys_call_table[%d] 为空, 放弃\n", __NR_ioctl);
		return -EIO;
	}
	wind_table_orig = g_sct_orig;

	wind_hook_stage("tbl-patch-enter");
	/*
	 * 顺序：先别名写，失败再试 set_memory_rw 那条。
	 * 原因：arm64 的 set_memory_rw/ro 只对 vmalloc 区（find_vm_area 命中
	 * 且带 VM_ALLOC）有效，对内核镜像 .rodata 直接返回 -EINVAL；
	 * 而别名写（vmap 出一份可写映射再 memcpy）对 rodata 有效。
	 */
	r = table_patch_write(slot, shim);
	wind_hook_stage(r ? "tbl-patch-fail" : "tbl-patch-done");
	if (r) {
		hook_log(PFX "改写 sys_call_table 失败 %d\n", r);
		return r;
	}
	g_sct_slot = slot;
	return 0;
}

/*
 * 写一个指针进 sys_call_table 指定槽位：别名写优先，失败再试数据补丁。
 */
static int table_patch_write(unsigned long slot, unsigned long val)
{
	int r = wind_patch_kernel_text(slot, &val, sizeof(val));

	if (r)
		r = wind_data_patch(slot, &val, sizeof(val));
	return r;
}

/*
 * 卸载时必须把 sys_call_table[__NR_ioctl] 还原成本来的函数，
 * 否则模块一卸载，任何 ioctl 都会跳进已被释放的模块内存 → 立刻崩。
 * 这里：写出前先确认槽位仍是我们的函数（避免覆盖别人改过的值），
 * 写完读回校验，失败就把两种补丁方式都再试一遍并打印错误。
 */
static void table_remove(void)
{
	unsigned long slot = g_sct_slot;
	unsigned long orig = g_sct_orig;
	int r;

	if (!slot || !orig)
		return;

	if (*(unsigned long *)slot != (unsigned long)wind_table_c) {
		/* 槽位不再是我们的函数：可能已被别人恢复，不要乱写 */
		pr_warn("wind: sys_call_table[%d] 已不是本模块函数, 跳过还原\n", __NR_ioctl);
		g_sct_slot = 0;
		return;
	}

	r = table_patch_write(slot, orig);
	if (r || *(unsigned long *)slot != orig) {
		/* 再试一次，仍失败就大声报错 */
		r = table_patch_write(slot, orig);
		if (r || *(unsigned long *)slot != orig) {
			pr_err("wind: sys_call_table[%d] 还原失败 r=%d, 仍为 %lx\n",
			       __NR_ioctl, r, *(unsigned long *)slot);
			return;        /* 保留 g_sct_slot，留现场便于排查 */
		}
	}
	g_sct_slot = 0;
	g_sct_orig = 0;
	g_target = 0;
}

static struct kretprobe g_krp;

/*
 * 注意：kretprobe 挂在 __arm64_sys_ioctl 上时，regs->regs[0] 是该函数的第一个
 * 入参（const struct pt_regs *uregs），不是 syscall 的 fd；必须再解一层。
 */
static struct pt_regs *hook_uregs(struct pt_regs *regs)
{
	struct pt_regs *ur = (struct pt_regs *)regs->regs[0];

	if (!ur || !user_mode(ur))
		return NULL;
	return ur;
}

static int krp_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pt_regs *ur = hook_uregs(regs);
	u64 *slot = (u64 *)ri->data;

	*slot = 0;
	if (!READ_ONCE(g_on) || !ur)
		return 0;
	if (!chan_allowed(ur))
		return 0;
	*slot = (u64)(uintptr_t)ur;   /* 返回时会话里 regs[0] 已是返回值，必须提前存 */
	return 1;
}

static int krp_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct pt_regs *ur = (struct pt_regs *)(uintptr_t)(*(u64 *)ri->data);

	if (!ur)
		return 0;
	regs->regs[0] = (unsigned long)chan_dispatch(ur);
	return 1;
}

static int kprobe_install(void)
{
	static const char *const syms[] = {
		/* GKI(CFI) 的 sys_call_table 指向 .cfi_jt 跳板，优先挂它 */
		"__arm64_sys_ioctl.cfi_jt",
		"__arm64_sys_ioctl",
		"__se_sys_ioctl",
		"sys_ioctl",
	};
	int i;

	for (i = 0; i < ARRAY_SIZE(syms); i++) {
		int r;

		memset(&g_krp, 0, sizeof(g_krp));
		g_krp.kp.symbol_name = syms[i];
		g_krp.entry_handler = krp_entry;
		g_krp.handler = krp_ret;
		g_krp.maxactive = 32;
		g_krp.data_size = sizeof(u64);
		r = register_kretprobe(&g_krp);
		if (r == 0) {
			g_engine = "kretprobe";
			strscpy(g_chan_engine, syms[i], sizeof(g_chan_engine));
			return 0;
		}
		g_krp.kp.addr = NULL;
	}
	return -ENOENT;
}

int wind_hook_install(void)
{
	unsigned long target;
	int tbl_ret = -9999, kp_ret = -9999;

	if (!READ_ONCE(chan_install)) {
		wind_hook_stage("hook-disabled");
		strscpy(g_chan_engine, "disabled(chan_install=0)", sizeof(g_chan_engine));
		return 0;
	}
	if (READ_ONCE(chan_step) == 1) {
		g_engine = "step1";
		strscpy(g_chan_engine, "step1", sizeof(g_chan_engine));
		return 0;
	}
	wind_hook_stage("hook-enter");
	strscpy(g_chan_engine, "enter", sizeof(g_chan_engine));
	chan_key_build();
	if (READ_ONCE(g_on)) {
		wind_hook_stage("hook-already-on");
		return 0;
	}

	/*
	 * 只认用户态传入的地址。
	 *
	 * 模块内的 wind_kallsyms_lookup_name() 是靠一次性 kprobe 解析出
	 * kallsyms_lookup_name 的函数指针再调用；实测在这台机器上
	 * 第一次调用就崩（chan_step=2 必崩、chan_step=1 正常），
	 * 说明解析出来的指针不可用。它同时也会往目标函数首字节写 BRK，
	 * 属于改内核文本，在 EL2 机器上同样致命。
	 * 因此这里彻底不再调用它：没传地址就直接失败，绝不去试。
	 */
	target = READ_ONCE(ioctl_addr);
	/*
	 * 未传参数时走 wind_kallsyms_lookup_name()；它当前恒返回 0
	 * （内核内部遍历方案因弱符号产生 GOT 重定位已被移除，
	 *  kprobe 解析出的指针调用会崩，两者都不再用），
	 * 因此实际有效路径是传入 sct_addr / ioctl_addr。
	 */
	if (!target)
		target = wind_kallsyms_lookup_name("__arm64_sys_ioctl");
	if (!target)
		target = wind_kallsyms_lookup_name("__se_sys_ioctl");
	if (!target)
		target = wind_kallsyms_lookup_name("sys_ioctl");

	if (!target) {
		/* 取不到就明确退出，绝不尝试任何"补救"手段 */
		strscpy(g_chan_engine, "off(no-sym)", sizeof(g_chan_engine));
		hook_log(PFX "未提供 ioctl_addr，放弃装 hook（"
			 "请用 /proc/kallsyms 取值后 insmod ... ioctl_addr=0x...）\n");
		wind_hook_stage("no-sym");
		return -ENOENT;
	}

	g_target = target;
	if (READ_ONCE(chan_step) == 2) {
		g_engine = "step2";
		strscpy(g_chan_engine, "step2", sizeof(g_chan_engine));
		return 0;
	}

	WRITE_ONCE(g_on, true);

	tbl_ret = -9999;
	kp_ret = -9999;
	if (hook_engine == 4 || hook_engine == 0) {
		if (windhook_install_ioctl() == 0) {
			g_engine = "rt";
			strscpy(g_chan_engine, windhook_engine_name(), sizeof(g_chan_engine));
			wind_hook_stage("rt-ok");
			return 0;
		}
		wind_hook_stage("rt-fail");
	}
	if (hook_engine == 3) {
		tbl_ret = table_install();
		if (tbl_ret == 0) {
			g_engine = "table";
			strscpy(g_chan_engine, "sys_call_table", sizeof(g_chan_engine));
			wind_hook_stage("table-ok");
			hook_log(PFX "表钩子就绪: sys_call_table[%d]\n", __NR_ioctl);
			return 0;
		}
		/*
		 * 表钩子失败绝不能再回退到内联/kretprobe：
		 * 那两条都会往内核文本写跳转或 BRK，在带 Gunyah(EL2)
		 * 的机器上必然触发故障重启 —— 之前"一装就崩"就是这里。
		 * 失败即放弃，留一个明确状态给用户态。
		 */
		hook_log(PFX "表钩子失败 %d，按策略不再回退（kprobe/内联会改内核文本）\n",
			 tbl_ret);
		wind_hook_stage("table-fail");
		WRITE_ONCE(g_on, false);
		g_engine = "off";
		strscpy(g_chan_engine, "table-fail", sizeof(g_chan_engine));
		return tbl_ret;
	}
	if (hook_engine != 1 && hook_engine != 3 && target) {
		if (!READ_ONCE(hook_kprobe_fb)) {
			hook_log(PFX "内联 hook 失败, 且未开启 kprobe 兜底(hook_kprobe_fb=1)\n");
			WRITE_ONCE(g_on, false);
			g_engine = "off";
			return -ENOENT;
		}
		hook_log(PFX "内联 hook 失败, 按 hook_kprobe_fb=1 回退 kretprobe(会掉帧)\n");
	}
	if (hook_engine != 2) {
		kp_ret = kprobe_install();
		if (kp_ret == 0) {
			hook_log(PFX "kretprobe(ioctl) 就绪 (fd=0x%x, sym=%s)\n",
				 WIND_CHAN_FD, g_chan_engine);
			return 0;
		}
	}
	WRITE_ONCE(g_on, false);
	g_engine = "off";
	snprintf(g_chan_engine, sizeof(g_chan_engine), "off(tbl=%d,kp=%d,tgt=%d)",
		 tbl_ret, kp_ret, target ? 1 : 0);
	hook_log(PFX "通道全部失败 tbl=%d kp=%d\n", tbl_ret, kp_ret);
		wind_hook_stage("all-fail");
	/* 不再中止加载：让参数可读，便于现场定位 */
	return 0;
}

void wind_hook_remove(void)
{
	/*
	 * 不能再用 if (!g_on) return; 做早退：install 的每条失败分支都会把
	 * g_on 置 false（entry 还把失败吞成 0），于是卸载时会整段跳过清理，
	 * 留下已打补丁的内核 text / 已注册的 kretprobe → 卸载后取指崩溃。
	 * 各子清理函数自带状态守卫，重复调用是幂等的。
	 */
	WRITE_ONCE(g_on, false);
	synchronize_rcu();
	windhook_remove_ioctl();
	table_remove();
	if (g_krp.kp.addr) {
		unregister_kretprobe(&g_krp);
		g_krp.kp.addr = NULL;
	}
	WRITE_ONCE(g_on, false);
	g_engine = "off";
	strscpy(g_chan_engine, "off", sizeof(g_chan_engine));
}

int wind_hook_state(void)
{
	return READ_ONCE(g_on) ? 1 : 0;
}

const char *wind_hook_engine(void)
{
	return g_engine;
}
