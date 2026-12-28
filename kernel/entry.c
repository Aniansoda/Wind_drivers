#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/fcntl.h>
#include <linux/set_memory.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/string.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <asm/page.h>
#include <asm/sysreg.h>
#include "compat.h"
#include "comm.h"
#include "windlic.h"
#include "ace.h"
#include "windcfg.h"
#include "memory.h"
#include "process.h"
#include "kgsl.h"
#include "sym.h"
#include "ptedbg.h"
#include "ghost.h"
#include "vinput.h"
#include "gyro_sck.h"

#ifndef WIND_BUILD_STAMP
#define WIND_BUILD_STAMP "dev"
#endif
#define WIND_BUILD_STAMP_STR	WIND_BUILD_STAMP
#ifdef WIND_USE_FULL_EMULATOR
#define WIND_FULL_EMU_FLAG	1
#else
#define WIND_FULL_EMU_FLAG	0
#endif
#include "ipibp.h"
#include "windipi.h"
#include "paras.h"
#include "pagehook.h"
#include "windanon.h"
#include "sharemem.h"
#include "modhide.h"
#include "api.h"
#include <linux/rcupdate.h>
bool g_wind_unloading;
static struct driver_session *g_sess;

extern int  wind_hide_reap(void);
extern void touch_release_all(void);
extern int  uxn_release_pid(pid_t pid);

/*
 * 目标进程退出后的连带清理：所有“按 pid 记死在全局状态里”的子系统都要收掉。
 * 不做这些的后果：触点永久按住、陀螺仪永久带偏移、ACE/隐藏把复用的 pid
 * 误算到新进程、uxn/ptedbg/sharemem 槽位只进不出（第 8/16 次起恒 -ENOSPC）。
 */
static void wind_target_cleanup(pid_t tgid)
{
	if (tgid <= 0)
		return;
	(void)uxn_release_pid(tgid);
	(void)wind_pt_release_tgid(tgid);
	(void)sharemem_release_owner(tgid);
	(void)wind_hide_reap();
	ace_clear_pid();
	touch_release_all();
	(void)ks_api_ksgyro_disable();
}

/* 会话是否仍可用；目标已退出时顺手做连带清理并拆会话 */
static bool wind_sess_ok(void)
{
	if (!g_sess || !g_sess->bound)
		return false;
	if (session_revalidate(g_sess))
		return true;
	wind_target_cleanup(g_sess->tgid);
	session_reset(g_sess);
	return false;
}

int wind_diag_format(char *buf, size_t len)
{
	extern u64 g_wind_hide_hits;
	extern void paras_stats(u64 *reqs, u64 *bad);
	extern const char *paras_host_name(void);
	extern int paras_host_id(void);
	extern int paras_hooks(void);
	extern u64 g_wind_hide_calls;
	extern u64 g_wind_hide_entry;
	extern int g_wind_hide_probes;
	extern int wind_hide_mode_get(void);
	extern int wind_modhide_state(void);
	u64 pr = 0, pb = 0;
	paras_stats(&pr, &pb);
	return snprintf(buf, len,
			"pagehook: %s\nsharemem: %s\n"
			"hide: mode=%d probes=%d entry=%llu calls=%llu hits=%llu\n"
			"paras: host=%s(%d) hooks=%d reqs=%llu bad=%llu\n"
			"modhide: %d\n",
			g_wind_diag_cb, g_wind_diag_ph, g_wind_diag_sm,
			wind_hide_mode_get(), g_wind_hide_probes,
			g_wind_hide_entry, g_wind_hide_calls, g_wind_hide_hits,
			paras_host_name(), paras_host_id(), paras_hooks(), pr, pb,
			wind_modhide_state());
}
static int wind_diag_get(char *buf, const struct kernel_param *kp)
{
	int n;
	(void)kp;
	n = wind_diag_format(buf, PAGE_SIZE);
	if (n < 0)
		return n;
	if ((size_t)n + 64u < PAGE_SIZE)
	if ((size_t)n + 64u < PAGE_SIZE)
		n += wind_xfer_last(buf + n, PAGE_SIZE - (size_t)n);
	return n;
}
static const struct kernel_param_ops wind_diag_ops = {
	.get = wind_diag_get,
};
module_param_cb(diag, &wind_diag_ops, NULL, 0444);
MODULE_PARM_DESC(diag, "最近一次 remove 的 PTE 还原诊断");
/*
 * 默认 3：默认值如果是 0，insmod 之后只做了符号解析，通道/子系统全不启动，
 * 用户态 probe 直接失败 —— 表现就是“模块加载了但连不上”。
 * 现场要最小化加载时用 init_level=0/1 显式指定。
 */

/*
 * 默认只做 level 1（通讯通道）。
 * level 2/3 会拉起会触碰 EL1/EL2 高危面的子系统：
 *   ipibp_init   → 写 MDSCR_EL1 / DBGBVR（EL2 默认 trap）
 *   wind_pt_init → 改 stage-1 PTE
 *   pagehook     → 改内核文本
 *   ace_init     → 注册 kretprobe（改内核文本）
 * 这些子系统本身没问题，之前会崩是因为 wind_patch_kernel_text 缺
 * TLB 无效化与跨核重新取指（已修，见 memory.c）。
 * 默认 0：只做符号解析与授权校验，不建通道、不装任何 hook。
 * 目的是让"刷入即崩"能被切成两段定位：
 *   insmod               → 只跑 sym/lic，崩就说明在这两步
 *   insmod init_level=1  → 再建通道
 *   insmod init_level=2  → 再拉 windcfg/sharemem/ipibp/pt
 *   insmod init_level=3  → 再拉 pagehook/ace
 */
static int init_level;
module_param_named(init_level, init_level, int, 0444);
MODULE_PARM_DESC(init_level,
	"初始化层级: 0=sym+lic(最小) 1=+通道 2=+cfg/sharemem/ipibp 3=全部(默认)");

static int chan_init_mark;
module_param_named(chan_init_mark, chan_init_mark, int, 0444);
MODULE_PARM_DESC(chan_init_mark, "只读: init 执行标记（0x5A5A=driver_entry 已进入）");

static int transport = 1;
module_param(transport, int, 0644);
MODULE_PARM_DESC(transport, "1=prctl hook(默认) 0=off(仅符号解析, 不建通道)");
static char paras_host[16] = "off";
module_param_string(paras, paras_host, sizeof(paras_host), 0644);
MODULE_PARM_DESC(paras, "off|uring  (只保留 io_uring 载体)");
static long handle_batch(struct driver_session *sess, unsigned long arg, bool is_write)
{
	BATCH_REQUEST head;
	PBATCH_REQUEST req = NULL;
	size_t total;
	long ret = -EINVAL;
	if (copy_from_user(&head, (void __user *)arg, sizeof(head)) != 0)
		return -EFAULT;
	if (head.count == 0 || head.count > 1024)
		return -EINVAL;
	total = sizeof(BATCH_REQUEST) + head.count * sizeof(BATCH_ITEM);
	req = kmalloc(total, GFP_KERNEL);
	if (!req)
		return -ENOMEM;
	if (copy_from_user(req, (void __user *)arg, total) != 0) {
		ret = -EFAULT;
		goto out;
	}
	ret = is_write
		? write_process_memory_batch(sess, req)
		: read_process_memory_batch(sess, req);
out:
	kfree(req);
	return ret;
}
static long dispatch_ioctl(unsigned int cmd, unsigned long arg)
{
	if (wind_lic_tick() != 0)
		return -EACCES;

	COPY_MEMORY cm;
	MODULE_BASE mb;
	MODE_REQUEST mode_req;
	char name[0x100] = {0};
	switch (cmd)
	{
	case OP_READ_MEM: case OP_WRITE_MEM:
	case OP_READ_BATCH: case OP_WRITE_BATCH:
	case OP_SET_MODE: case OP_MODULE_BASE:
	case OP_HIDE_FILE:
		if (!g_sess || !g_sess->bound)
			return -ENOTCONN;
		/*
		 * 目标进程被 -9 / 崩溃后，task->mm 会变 NULL。旧代码把它当
		 * 会话有效性判据，且没有任何复位路径 → 之后每个请求都是
		 * -ENOTCONN，而唯一能救的 OP_BIND 对已死目标又返回 -ESRCH，
		 * 用户态于是永久失联。这里就地拆会话并明确回 -ESRCH：
		 * 客户端重新 BIND 就自愈。
		 */
		if (!wind_sess_ok())
			return -ESRCH;
		break;
	default:
		break;
	}
	switch (cmd)
	{
	case OP_BIND:
	{
		pid_t pid = (pid_t)arg;
		if (pid <= 1)
			return -EINVAL;
		pr_info("wind: BIND pid=%d\n", pid);
		if (!g_sess) {
			g_sess = session_create();
			if (!g_sess)
				return -ENOMEM;
		}
		session_bind(g_sess, pid);
		if (!g_sess->bound) {
			pr_warn("wind: BIND pid=%d 失败(无 mm 或已退出)\n", pid);
			return -ESRCH;
		}
		pr_info("wind: BIND pid=%d ok\n", pid);
		windcfg_bind_pid(pid);
		return 0;
	}
	case OP_UNBIND:
	{
		/*
		 * 只复位不 kfree：并发请求可能正持有 g_sess 指针，
		 * 在这里 free 会让它们踩到已释放内存（UAF）。
		 */
		if (g_sess)
			session_reset(g_sess);
		return 0;
	}
	case OP_SET_MODE:
	{
		if (!g_sess)
			return -ESRCH;
		if (copy_from_user(&mode_req, (void __user *)arg, sizeof(mode_req)) != 0)
			return -EFAULT;
		if (mode_req.mode > MODE_SAFE)
			return -EINVAL;
		g_sess->read_mode = mode_req.mode;
		return 0;
	}
	case OP_READ_MEM:
	{
		if (!g_sess)
			return -ESRCH;
		if (copy_from_user(&cm, (void __user *)arg, sizeof(cm)) != 0)
			return -EFAULT;
		if (read_process_memory(g_sess, cm.addr, (void __user *)cm.buffer, cm.size) == false)
			return -EFAULT;
		return 0;
	}
	case OP_WRITE_MEM:
	{
		if (!g_sess)
			return -ESRCH;
		if (copy_from_user(&cm, (void __user *)arg, sizeof(cm)) != 0)
			return -EFAULT;
		if (write_process_memory(g_sess, cm.addr, (const void __user *)cm.buffer, cm.size) == false)
			return -EFAULT;
		return 0;
	}
	case OP_READ_BATCH:
		if (!g_sess)
			return -ESRCH;
		return handle_batch(g_sess, arg, false);
	case OP_WRITE_BATCH:
		if (!g_sess)
			return -ESRCH;
		return handle_batch(g_sess, arg, true);
	case OP_STATS:
	{
		struct wind_map_stats st;
		wind_map_cache_get_stats(&st);
		if (copy_to_user((void __user *)arg, &st, sizeof(st)) != 0)
			return -EFAULT;
		return 0;
	}
	case OP_MODULE_BASE:
	{
		if (!g_sess)
			return -ESRCH;
		if (copy_from_user(&mb, (void __user *)arg, sizeof(mb)) != 0 ||
		    copy_from_user(name, (void __user *)mb.name, sizeof(name) - 1) != 0)
			return -EFAULT;
		mb.base = get_module_base(g_sess, name);
		if (copy_to_user((void __user *)arg, &mb, sizeof(mb)) != 0)
			return -EFAULT;
		return 0;
	}
	case OP_HIDE_FILE:
	{
		char hide_path[256] = {0};
		if (copy_from_user(hide_path, (void __user *)arg, sizeof(hide_path) - 1) != 0)
			return -EFAULT;
		return hide_file(hide_path);
	}
	case OP_HIDE_PROCESS:
		return hide_process((pid_t)arg);
	case OP_UNHIDE_ALL:
		return unhide_all();
	case OP_KGSL_HIDE:
		return kgsl_hide_pid((pid_t)arg);
	case OP_KGSL_HOOK:
		return kgsl_hook_install();
	case OP_ACE_SET:
		return ace_ctrl_set((const void __user *)arg);
	case OP_ACE_QUERY:
		return ace_ctrl_query((void __user *)arg);
	case OP_PAGE_HOOK:
	{
		PAGE_HOOK_REQUEST req;
		struct mm_struct *mm;
		u8 *kbuf;
		int ret;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (!g_sess || !g_sess->bound)
			return -ENOTCONN;
		if (!wind_sess_ok())
			return -ESRCH;
		/* 取一份带引用的 mm：目标并发退出/换绑时不会踩到已释放的 mm */
		mm = session_get_mm(g_sess);
		if (!mm)
			return -ESRCH;
		if (req.action == PAGE_HOOK_REMOVE)
			{ ret = pagehook_remove(mm, req.address); wind_mmput(mm); return ret; }
		if (req.action != PAGE_HOOK_INSTALL)
			{ wind_mmput(mm); return -EINVAL; }
		if (!req.patch_buffer || !req.patch_size ||
		    req.patch_size > PAGE_HOOK_PATCH_MAX)
			{ wind_mmput(mm); return -EINVAL; }
		kbuf = kmalloc(req.patch_size, GFP_KERNEL);
		if (!kbuf)
			{ wind_mmput(mm); return -ENOMEM; }
		if (copy_from_user(kbuf, (void __user *)req.patch_buffer,
				   req.patch_size)) {
			kfree(kbuf);
			wind_mmput(mm);
			return -EFAULT;
		}
		ret = pagehook_install(mm, req.address, kbuf, req.patch_size);
		kfree(kbuf);
		wind_mmput(mm);
		return ret;
	}
	case OP_HOOK_VIEW:
	{
		HOOK_VIEW_REQUEST req;
		struct mm_struct *mm;
		int ret;

		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (!g_sess || !g_sess->bound)
			return -ENOTCONN;
		if (!wind_sess_ok())
			return -ESRCH;
		mm = session_get_mm(g_sess);
		if (!mm)
			return -ESRCH;
		ret = pagehook_set_view(mm, req.address, req.view);
		wind_mmput(mm);
		return ret;
	}
	case OP_PAGEHOOK_STAT:
	{
		PAGEHOOK_STAT st;
		pagehook_get_stat(&st);
		if (copy_to_user((void __user *)arg, &st, sizeof(st)))
			return -EFAULT;
		return 0;
	}
	case OP_MEM_ALLOC:
	{
		SHAREMEM_REQUEST req;
		u64 tva = 0, cva = 0, sz = 0;
		struct mm_struct *mm;
		int ret;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (!g_sess || !g_sess->bound)
			return -ENOTCONN;
		if (!wind_sess_ok())
			return -ESRCH;
		mm = session_get_mm(g_sess);
		if (!mm)
			return -ESRCH;
		ret = sharemem_alloc(mm, current->mm,
				     req.size, req.protection, &tva, &cva, &sz);
		wind_mmput(mm);
		if (ret)
			return ret;
		req.target_address = tva;
		req.caller_address = cva;
		req.allocated_size = sz;
		if (copy_to_user((void __user *)arg, &req, sizeof(req)))
			return -EFAULT;
		return 0;
	}
	case OP_MEM_FREE:
	{
		SHAREMEM_REQUEST req;
		struct mm_struct *mm;
		int ret;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (!g_sess || !g_sess->bound)
			return -ENOTCONN;
		mm = session_get_mm(g_sess);
		if (!mm)
			return -ESRCH;
		ret = sharemem_free(mm, req.target_address);
		wind_mmput(mm);
		return ret;
	}
	case OP_DIAG:
	{
		char *kbuf;
		int n;
		if (!arg)
			return -EINVAL;
		kbuf = kmalloc(WIND_DIAG_MAX, GFP_KERNEL);
		if (!kbuf)
			return -ENOMEM;
		n = wind_diag_format(kbuf, WIND_DIAG_MAX);
		if (n < 0) {
			kfree(kbuf);
			return n;
		}
		if (copy_to_user((void __user *)arg, kbuf,
				 (size_t)n + 1 > WIND_DIAG_MAX
					 ? WIND_DIAG_MAX : (size_t)n + 1)) {
			kfree(kbuf);
			return -EFAULT;
		}
		kfree(kbuf);
		return n;
	}
	case OP_TOUCH:
		return ks_api_touch((void __user *)arg);
	case OP_TOUCH_STATUS:
		return ks_api_touch_status((void __user *)arg);
	case OP_KSGYRO_SETUP:
		return ks_api_ksgyro_setup((void __user *)arg);
	case OP_KSGYRO_MOTION:
		return ks_api_ksgyro_motion((void __user *)arg);
	case OP_KSGYRO_GET:
		return ks_api_ksgyro_get((void __user *)arg);
	case OP_KSGYRO_DISABLE:
		return ks_api_ksgyro_disable();
	case OP_UDP_INIT:
		return ks_api_udp_init((void __user *)arg);
	case OP_UDP_READ:
		return ks_api_udp_read((void __user *)arg);
	case OP_UDP_STOP:
		return ks_api_udp_stop();
	case OP_PT_ADD: {
		PT_REQUEST *r = (PT_REQUEST *)arg;

		if (!r)
			return -EINVAL;
		return wind_pt_add(r->tgid, r->va, r->len, r->kind);
	}
	case OP_PT_DEL: {
		PT_REQUEST *r = (PT_REQUEST *)arg;

		if (!r)
			return -EINVAL;
		return wind_pt_del(r->tgid, r->va);
	}
	case OP_PT_CLEAR:
		wind_pt_clear();
		return 0;
	case OP_PT_QUERY: {
		PT_STAT *st = (PT_STAT *)arg;

		if (!st)
			return -EINVAL;
		return wind_pt_query((struct wind_pt_stat *)st, 8);
	}
	case OP_VINPUT_ACTIVE:
		return wind_vinput_active();
	case OP_IPI_SESSION: {
		struct wind_ipi_req *q = (struct wind_ipi_req *)arg;

		if (!q || !q->tid)
			return -EINVAL;
		return wind_ipi_session_create(q->tid, q->capacity);
	}
	case OP_IPI_START:
		return wind_ipi_sampler_start((u32)(uintptr_t)arg);
	case OP_IPI_STOP:
		return wind_ipi_sampler_stop();
	case OP_IPI_STATS: {
		struct wind_ipi_stats *st = (struct wind_ipi_stats *)arg;

		if (!st)
			return -EINVAL;
		return wind_ipi_stats_get(st);
	}
	case OP_IPI_READ: {
		struct wind_ipi_fp_regs *fr = (struct wind_ipi_fp_regs *)arg;

		if (!fr)
			return -EINVAL;
		return wind_ipi_read_one(fr);
	}
	case OP_IPI_WRITE: {
		struct wind_ipi_fp_regs *fr = (struct wind_ipi_fp_regs *)arg;

		if (!fr)
			return -EINVAL;
		if (fr->valid)
			return wind_ipi_write_fp(fr);
		return wind_ipi_write_regs(&fr->gp);
	}

	case OP_GYRO_SCK_START:
		return wind_gyro_sck_start();
	case OP_GYRO_SCK_STOP:
		wind_gyro_sck_stop();
		return 0;
	case OP_GYRO_SCK_CFG: {
		GYRO_SCK_CFG *q = (GYRO_SCK_CFG *)arg;

		if (!q)
			return -EINVAL;
		{
			struct wind_gyro_cfg c;

			memset(&c, 0, sizeof(c));
			c.enable = q->enable;
			c.silence = q->silence;
			c.sx = q->sx; c.sy = q->sy; c.sz = q->sz;
			c.ox = q->ox; c.oy = q->oy; c.oz = q->oz;
			c.tgid = q->tgid;
			wind_gyro_sck_set_cfg(&c);
		}
		return 0;
	}
	case OP_GYRO_SCK_STAT: {
		GYRO_SCK_STAT *out = (GYRO_SCK_STAT *)arg;
		struct wind_gyro_stat st;

		if (!out)
			return -EINVAL;
		wind_gyro_sck_get_stat(&st);
		out->on = st.on;
		out->tgid = st.tgid;
		out->calls = st.calls;
		out->events = st.events;
		out->rewritten = st.rewritten;
		out->last_err = st.last_err;
		return 0;
	}
	case OP_IPIBP:
		return ipibp_control((void __user *)arg);
	case OP_UXN:
		return ks_api_uxn((void __user *)arg);
	case OP_PARAS_STATE:
	{
		PARAS_STATE st;
		memset(&st, 0, sizeof(st));
		st.host = paras_host_id();
		st.hooks = paras_hooks();
		paras_stats(&st.reqs, &st.bad);
		strscpy(st.host_name, paras_host_name(),
			sizeof(st.host_name));
		if (copy_to_user((void __user *)arg, &st, sizeof(st)))
			return -EFAULT;
		return 0;
	}
	case OP_MODULE_HIDE:
		return wind_modhide_init();
	case OP_MODULE_SHOW:
		return wind_modhide_restore();
	case OP_MODULE_STATE:
		return wind_modhide_state();
	default:
		return -ENOTTY;
	}
}
long wind_dispatch_ioctl(unsigned int cmd, unsigned long arg)
{
	return dispatch_ioctl(cmd, arg);
}
static int __init driver_entry(void)
{
	int ret;

	WRITE_ONCE(chan_init_mark, 0x5A5A);
	/* init_level < 0：空 init，只验证“内核调用模块 init”这条路径本身是否可用 */
	if (init_level < 0)
		return 0;
	strscpy(g_wind_diag_cb, "-", sizeof(g_wind_diag_cb));
	strscpy(g_wind_diag_ph, "-", sizeof(g_wind_diag_ph));
	strscpy(g_wind_diag_sm, "-", sizeof(g_wind_diag_sm));
	printk("[+] wind driver_entry");
	printk(KERN_INFO "wind: build by 川上富江Tomie | rev=p0fix-ioctlhook | transport=%d\n",
	       transport);
	/* 构建标识：刷错包时一眼能看出来是哪次编译的 */
	printk(KERN_INFO "wind: build stamp=%s | full_emu=%d\n",
	       WIND_BUILD_STAMP_STR, WIND_FULL_EMU_FLAG);
	printk(KERN_INFO "wind: layout task_struct={size=%zu mm=%zu usage=%zu pid=%zu comm=%zu} inode={size=%zu i_fop=%zu} mm_struct={size=%zu task_size=%zu}\n",
	       sizeof(struct task_struct),
	       offsetof(struct task_struct, mm),
	       offsetof(struct task_struct, usage),
	       offsetof(struct task_struct, pid),
	       offsetof(struct task_struct, comm),
	       sizeof(struct inode),
	       offsetof(struct inode, i_fop),
	       sizeof(struct mm_struct),
	       offsetof(struct mm_struct, task_size));
	printk(KERN_INFO "wind: layout2 mm_struct.pgd=%zu  (编译期值; 设备侧真值用 tools/btf_offsets.py 量)\n",
	       offsetof(struct mm_struct, pgd));
	wind_hook_stage("entry");
	printk(KERN_ERR "wind: 即将 sym_init\n");
	ret = wind_sym_init();
	if (ret) {
		wind_hook_stage("sym-fail");
		return ret;
	}
	wind_hook_stage("sym-ok");
	printk(KERN_ERR "wind: 即将 lic_init\n");
	ret = wind_lic_init();
	if (ret) {
		wind_hook_stage("lic-fail");
		wind_sym_exit();
		return ret;
	}
	wind_hook_stage("lic-ok");
	/*
	 * 通道尽早建立：一旦失败就直接返回，此时还没有挂任何 kprobe/调试寄存器，
	 * 不会留下"加载失败但残留 hook"的状态（那种状态卸载时会崩/重启）。
	 */
	if (init_level >= 1) {
		ret = wind_hook_install();
		wind_hook_stage("hook-returned");
		if (ret) {
			printk(KERN_ERR "wind: hook 通道失败 %d\n", ret);
			ret = 0;
		}
	}
	if (init_level >= 2) {
		windcfg_init();
		sharemem_module_init();
		ipibp_init();
	}
	if (init_level >= 2)
		wind_pt_init();
	if (init_level >= 3) {
		pagehook_module_init();
	}
	if (transport == 0) {
		printk(KERN_INFO "wind: transport=0, 只做符号解析, 不建通道\n");
		if (init_level >= 3 && ace_init() != 0)
			pr_warn("[wind] ace init failed\n");
		return 0;
	}
	/* transport=2：共享页通道（不挂 hook，不依赖 CFI） */
	if (init_level >= 2 && paras_host[0] && strcmp(paras_host, "off"))
		paras_init(paras_host);
	printk(KERN_INFO "wind: hook engine=%s state=%d strict=%d\n",
	       wind_hook_engine(), wind_hook_state(), 0);
	if (init_level >= 3) {
		ks_api_init();
		/*
		 * 只有在“确实存在用户态入口”时才隐藏自己。
		 * 否则模块被摘出 modules 链表后：rmmod 按名字找不到（ENODEV）、
		 * OP_MODULE_SHOW 也进不来 → 模块永远下不掉，只能重启。
		 */
		if (windcfg_hide_driver_on()) {
			int live = wind_hook_state() ||
				   paras_hooks();

			if (transport != 0 && live) {
				wind_modhide_init();
			} else {
				pr_warn("[wind] 没有可用的用户态入口, 跳过模块隐藏"
					"(否则 rmmod 将不可用); 需要隐藏请加 modhide 显式打开\n");
			}
		}
	}
printk(KERN_INFO "wind: init 完成 level=%d\n", init_level);
	return 0;
}
static void __exit driver_unload(void)
{
	/*
	 * 卸载顺序：先掐入口 → 再停线程 → 再取消回调 → 再还原现场 → 最后收自己。
	 * 会在整个拆卸过程中继续把 OP_* 分发进已经被释放的子系统，随机 panic
	 * 或卡死在 mmap_lock 上（表现为 rmmod 卡 D 状态）。
	 */
	WRITE_ONCE(g_wind_unloading, true);
	synchronize_rcu();
	printk("[+] wind: unload start\n");
	wind_hook_remove();          /* 先拆 ioctl 通道：之后不会再有新请求进来 */
	printk("[+] wind: -hook\n");
	paras_exit();
	printk("[+] wind: -paras\n");
	printk("[+] wind: -chan\n");
	synchronize_rcu();

	/* 恢复可见性：必须在任何 free 之前；仍失败则自环兜底，避免 free_module 写 LIST_POISON */
	(void)wind_modhide_restore();
	if (wind_modhide_list_hidden()) {
		pr_err("[wind] module 链表恢复失败, 用自环兜底(避免 free_module 写 LIST_POISON)\n");
		INIT_LIST_HEAD(&THIS_MODULE->list);
	}
	wind_modhide_exit();
	printk("[+] wind: -modhide\n");
	unhide_all();
	printk("[+] wind: -hide\n");
	ace_exit();
	printk("[+] wind: -ace\n");
	ipibp_exit();
	wind_gyro_sck_stop();
	(void)wind_ghost_exit_all();
	ks_api_exit();
	printk("[+] wind: -ks\n");
	kgsl_hook_remove();
	printk("[+] wind: -kgsl\n");
	wind_vinput_exit();
	wind_pt_exit();
	pagehook_module_exit();
	sharemem_module_exit();
	windcfg_exit();
	printk("[+] wind: -cfg\n");
	printk("[+] wind: wait rcu\n");
	synchronize_rcu();
	wind_map_cache_purge();
	printk("[+] wind: -maps\n");
	if (g_sess) {
		session_destroy(g_sess);
		g_sess = NULL;
	}
	wind_lic_exit();
	wind_sym_exit();
	printk("[+] wind: unload done\n");
}
/*
 * GKI 的 cfi_init() 通过符号名定位模块 init:
 *     init = find_kallsyms_symbol_value(mod, "__cfi_jt_init_module");
 *     if (init) mod->init = *init;   // 解引用后才是函数地址
 * Ubuntu clang 生成的跳表项叫 "init_module.cfi_jt"（是代码，不是数据槽），
 * 名字与语义都对不上，于是 mod->init 恒为 NULL，模块加载成功但 init 不执行。
 * 这里补两个数据槽，内容就是 init/cleanup 的地址，名字按 Android GKI 约定。
 */
extern int init_module(void);
extern void cleanup_module(void);
/*
 * 用弱符号 + 与工具链完全一致的类型（标量 const void *）：
 *  - 5.15 等已由 LTO/CFI 生成同名强符号时，链接器取它的，不冲突
 *  - 5.10 / 5.4 等未生成时，用这个数据槽兜底
 * 符号地址处存的就是 init/cleanup 的指针，符合 cfi_init() 的
 *   init = find_symbol_value(mod, "__cfi_jt_init_module"); mod->init = *init;
 */
#if !IS_ENABLED(CONFIG_CFI_CLANG)
/*
 * 仅在未启用 CFI 的树上自己补（那些树的工具链不会生成这两个符号）。
 * 启用 CFI 的树（5.15 等）由编译器生成同名强符号，这里必须完全跳过，
 * 否则同一编译单元会报 redefinition。
 */
const void *__cfi_jt_init_module = (void *)&init_module;
const void *__cfi_jt_cleanup_module = (void *)&cleanup_module;
#endif

module_init(driver_entry);
module_exit(driver_unload);
MODULE_DESCRIPTION("Wind Linux driver - kernel driver for all devices.");
MODULE_LICENSE("GPL");
MODULE_AUTHOR("川上富江Tomie");
MODULE_AUTHOR("TomieNian-阿念");
MODULE_VERSION("2026.12-ioctl");
