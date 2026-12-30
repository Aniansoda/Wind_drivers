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
#include "windcfg.h"
#include "memory.h"
#include "process.h"
#include "kgsl.h"
#include "sym.h"
#include "ptedbg.h"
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

 
static void wind_target_cleanup(pid_t tgid)
{
	if (tgid <= 0)
		return;
	(void)uxn_release_pid(tgid);
	(void)wind_pt_release_tgid(tgid);
	(void)sharemem_release_owner(tgid);
	(void)wind_hide_reap();
	touch_release_all();
	(void)gyro_api_disable();
}

 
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
	extern u64 g_wind_hide_calls;
	extern u64 g_wind_hide_entry;
	extern int g_wind_hide_probes;
	extern int wind_hide_mode_get(void);
	extern int wind_modhide_state(void);
	return snprintf(buf, len,
			"sharemem: %s\n"
			"hide: mode=%d probes=%d entry=%llu calls=%llu hits=%llu\n"
			"modhide: %d\n",
			g_wind_diag_sm,
			wind_hide_mode_get(), g_wind_hide_probes,
			g_wind_hide_entry, g_wind_hide_calls, g_wind_hide_hits,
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
		n += wind_xfer_last(buf + n, PAGE_SIZE - (size_t)n);
	return n;
}
static const struct kernel_param_ops wind_diag_ops = {
	.get = wind_diag_get,
};
module_param_cb(diag, &wind_diag_ops, NULL, 0444);
MODULE_PARM_DESC(diag, "最近一次 remove 的 PTE 还原诊断");

 

 
static int init_level = 3;
module_param_named(init_level, init_level, int, 0444);
static unsigned long init_skip = 4;
module_param_named(init_skip, init_skip, ulong, 0444);
MODULE_PARM_DESC(init_skip, "bit0=windcfg bit1=ipibp bit2=pt(默认懒加载) bit3=ks_api");
MODULE_PARM_DESC(init_level,
	"初始化层级: 0=仅符号解析 1=+通道 2=+cfg/sharemem/ipibp/pt 3=+ks_api/模块隐藏(默认)");

static int chan_init_mark;
module_param_named(chan_init_mark, chan_init_mark, int, 0444);
MODULE_PARM_DESC(chan_init_mark, "只读: init 执行标记（0x5A5A=driver_entry 已进入）");

static int transport = 1;
module_param(transport, int, 0644);
MODULE_PARM_DESC(transport, "1=anon inode 通道(默认) 0=off(仅符号解析, 不建通道)");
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
	COPY_MEMORY cm;
	MODULE_BASE mb;
	MODE_REQUEST mode_req;
	char name[0x100] = {0};

	if (wind_lic_tick() != 0)
		return -EACCES;
	switch (cmd)
	{
	case OP_READ_MEM: case OP_WRITE_MEM:
	case OP_READ_BATCH: case OP_WRITE_BATCH:
	case OP_SET_MODE: case OP_MODULE_BASE:
	case OP_HIDE_FILE:
		if (!g_sess || !g_sess->bound)
			return -ENOTCONN;
		

 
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
	case OP_GYRO_SETUP:
		return gyro_api_setup((void __user *)arg);
	case OP_GYRO_MOTION:
		return gyro_api_motion((void __user *)arg);
	case OP_GYRO_GET:
		return gyro_api_get((void __user *)arg);
	case OP_GYRO_DISABLE:
		return gyro_api_disable();
	case OP_UDP_INIT:
		return ks_api_udp_init((void __user *)arg);
	case OP_UDP_READ:
		return ks_api_udp_read((void __user *)arg);
	case OP_UDP_STOP:
		return ks_api_udp_stop();
	case OP_PT_ADD: {
		PT_REQUEST r;
		int pr = wind_pt_ensure();

		if (pr)
			return pr;
		if (!arg)
			return -EINVAL;
		if (copy_from_user(&r, (void __user *)arg, sizeof(r)))
			return -EFAULT;
		return wind_pt_add(r.tgid, r.va, r.len, r.kind);
	}
	case OP_PT_DEL: {
		PT_REQUEST r;

		if (!arg)
			return -EINVAL;
		if (copy_from_user(&r, (void __user *)arg, sizeof(r)))
			return -EFAULT;
		return wind_pt_del(r.tgid, r.va);
	}
	case OP_PT_CLEAR:
		wind_pt_clear();
		return 0;
	case OP_PT_QUERY: {
		PT_STAT st[8];
		int n;

		if (!arg)
			return -EINVAL;
		n = wind_pt_query((struct wind_pt_stat *)st, 8);
		if (n < 0)
			return n;
		if (copy_to_user((void __user *)arg, st, (size_t)n * sizeof(st[0])))
			return -EFAULT;
		return n;
	}
	case OP_VINPUT_ACTIVE:
		return wind_vinput_active();
	case OP_IPI_SESSION: {
		struct wind_ipi_req q;

		if (!arg)
			return -EINVAL;
		if (copy_from_user(&q, (void __user *)arg, sizeof(q)))
			return -EFAULT;
		if (!q.tid)
			return -EINVAL;
		return wind_ipi_session_create(q.tid, q.capacity);
	}
	case OP_IPI_START:
		return wind_ipi_sampler_start((u32)(uintptr_t)arg);
	case OP_IPI_STOP:
		return wind_ipi_sampler_stop();
	case OP_IPI_STATS: {
		struct wind_ipi_stats st;
		int r;

		if (!arg)
			return -EINVAL;
		r = wind_ipi_stats_get(&st);
		if (r)
			return r;
		if (copy_to_user((void __user *)arg, &st, sizeof(st)))
			return -EFAULT;
		return 0;
	}
	case OP_IPI_READ: {
		struct wind_ipi_fp_regs fr;
		int r;

		if (!arg)
			return -EINVAL;
		r = wind_ipi_read_one(&fr);
		if (r)
			return r;
		if (copy_to_user((void __user *)arg, &fr, sizeof(fr)))
			return -EFAULT;
		return 0;
	}
	case OP_IPI_WRITE: {
		struct wind_ipi_fp_regs fr;

		if (!arg)
			return -EINVAL;
		if (copy_from_user(&fr, (void __user *)arg, sizeof(fr)))
			return -EFAULT;
		if (fr.valid)
			return wind_ipi_write_fp(&fr);
		return wind_ipi_write_regs(&fr.gp);
	}

	case OP_GYRO_SCK_START:
		return wind_gyro_sck_start();
	case OP_GYRO_SCK_STOP:
		wind_gyro_sck_stop();
		return 0;
	case OP_GYRO_SCK_CFG: {
		GYRO_SCK_CFG q;
		struct wind_gyro_cfg c;

		if (!arg)
			return -EINVAL;
		if (copy_from_user(&q, (void __user *)arg, sizeof(q)))
			return -EFAULT;
		memset(&c, 0, sizeof(c));
		c.enable = q.enable;
		c.silence = q.silence;
		c.sx = q.sx; c.sy = q.sy; c.sz = q.sz;
		c.ox = q.ox; c.oy = q.oy; c.oz = q.oz;
		c.tgid = q.tgid;
		wind_gyro_sck_set_cfg(&c);
		return 0;
	}
	case OP_GYRO_SCK_STAT: {
		GYRO_SCK_STAT out;
		struct wind_gyro_stat st;

		if (!arg)
			return -EINVAL;
		memset(&out, 0, sizeof(out));
		wind_gyro_sck_get_stat(&st);
		out.on = st.on;
		out.tgid = st.tgid;
		out.calls = st.calls;
		out.events = st.events;
		out.rewritten = st.rewritten;
		out.last_err = st.last_err;
		if (copy_to_user((void __user *)arg, &out, sizeof(out)))
			return -EFAULT;
		return 0;
	}
	case OP_IPIBP:
		return ipibp_control((void __user *)arg);
	case OP_UXN:
		return ks_api_uxn((void __user *)arg);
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
	wind_ipi_init();
	 
	if (init_level < 0)
		return 0;
	strscpy(g_wind_diag_sm, "-", sizeof(g_wind_diag_sm));
	printk("[+] wind driver_entry");
	printk(KERN_INFO "wind: build by 川上富江Tomie | rev=p0fix-ioctlhook | transport=%d\n",
	       transport);
	 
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
	

 
	if (init_level >= 1) {
		ret = wind_hook_install();
		if (ret) {
			char st[32];

			snprintf(st, sizeof(st), "hook-fail-%d", ret);
			wind_hook_stage(st);
			printk(KERN_ERR "wind: hook 通道失败 %d\n", ret);
			ret = 0;
		}
	}
	if (init_level >= 2) {
		wind_hook_stage("cfg-pre");
		if (!(init_skip & 1))
			windcfg_init();
		wind_hook_stage("cfg-done");
		sharemem_module_init();
		if (!(init_skip & 2))
			ipibp_init();
		wind_hook_stage("ipibp-done");
	}
	if (init_level >= 2 && !(init_skip & 4))
		wind_pt_init();
	wind_hook_stage("pt-done");
	if (transport == 0) {
		printk(KERN_INFO "wind: transport=0, 只做符号解析, 不建通道\n");
		return 0;
	}
	printk(KERN_INFO "wind: hook engine=%s state=%d strict=%d\n",
	       wind_hook_engine(), wind_hook_state(), 0);
	if (init_level >= 3) {
		wind_hook_stage("ks-pre");
		if (!(init_skip & 8))
			ks_api_init();
		wind_hook_stage("ks-done");
		

 
		if (windcfg_hide_driver_on()) {
			int live = wind_hook_state();

			if (transport != 0 && live) {
				wind_hook_stage("modhide-pre");
				wind_modhide_init();
				wind_hook_stage("modhide-done");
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
	

 
	WRITE_ONCE(g_wind_unloading, true);
	synchronize_rcu();
	printk("[+] wind: unload start\n");
	wind_hook_remove();           
	wind_ipi_exit();
	printk("[+] wind: -hook\n");
	printk("[+] wind: -chan\n");
	synchronize_rcu();

	 
	(void)wind_modhide_restore();
	if (wind_modhide_list_hidden()) {
		pr_err("[wind] module 链表恢复失败, 用自环兜底(避免 free_module 写 LIST_POISON)\n");
		INIT_LIST_HEAD(&THIS_MODULE->list);
	}
	wind_modhide_exit();
	printk("[+] wind: -modhide\n");
	unhide_all();
	printk("[+] wind: -hide\n");
	ipibp_exit();
	wind_gyro_sck_stop();
	ks_api_exit();
	printk("[+] wind: -ks\n");
	kgsl_hook_remove();
	printk("[+] wind: -kgsl\n");
	wind_vinput_exit();
	wind_pt_exit();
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

 
extern int init_module(void);
extern void cleanup_module(void);

 
#if !IS_ENABLED(CONFIG_CFI_CLANG)

 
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
