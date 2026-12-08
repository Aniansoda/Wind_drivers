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
#include "ace.h"
#include "windcfg.h"
#include "memory.h"
#include "process.h"
#include "kgsl.h"
#include "gyro.h"
#include "sym.h"
#include "nlcomm.h"
#include "paras.h"
#include "clonebp.h"
#include "pagehook.h"
#include "sharemem.h"
#include "modhide.h"
#include "ks_api.h"
#include <linux/rcupdate.h>
bool g_wind_unloading;
static struct driver_session *g_sess;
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
			"clonebp: %s\npagehook: %s\nsharemem: %s\n"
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
		n += clonebp_last_error(buf + n, PAGE_SIZE - (size_t)n);
	if ((size_t)n + 64u < PAGE_SIZE)
		n += wind_xfer_last(buf + n, PAGE_SIZE - (size_t)n);
	return n;
}
static const struct kernel_param_ops wind_diag_ops = {
	.get = wind_diag_get,
};
module_param_cb(diag, &wind_diag_ops, NULL, 0444);
MODULE_PARM_DESC(diag, "最近一次 remove 的 PTE 还原诊断");
static int transport = 1;
module_param(transport, int, 0644);
MODULE_PARM_DESC(transport, "1=netlink(默认) 0=off(仅符号解析, 不建通道)");
static char paras_host[16] = "off";
module_param_string(paras, paras_host, sizeof(paras_host), 0644);
MODULE_PARM_DESC(paras, "off|zygote|netd|both");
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
long wind_dispatch_ioctl(unsigned int cmd, unsigned long arg);
static long dispatch_ioctl(unsigned int cmd, unsigned long arg)
{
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
		if (!g_sess || !g_sess->bound || !g_sess->task || !g_sess->task->mm)
			return -ENOTCONN;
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
		if (g_sess) {
			session_destroy(g_sess);
			g_sess = NULL;
		}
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
	case OP_GYRO_INSTALL:
		if (!windcfg_gyro_on())
			return -EOPNOTSUPP;
		return gyro_install((pid_t)arg);
	case OP_GYRO_REMOVE:
		gyro_remove();
		return 0;
	case OP_GYRO_SET:
	{
		GYRO_REQUEST gr;
		if (copy_from_user(&gr, (void __user *)arg, sizeof(gr)) != 0)
			return -EFAULT;
		gyro_set_velocity(gr.rx, gr.ry, gr.rz);
		return 0;
	}
	case OP_GYRO_ENABLE:
		gyro_set_enabled((bool)arg);
		return 0;
	case OP_GYRO_STOP:
		return gyro_stop();
	case OP_GYRO_RESUME:
		return gyro_resume();
	case OP_CLONEBP_SET:
		return clonebp_set_pid((uint32_t)0, (const void __user *)arg);
	case OP_CLONEBP_REMOVE:
		return clonebp_remove_all(NULL);
	case OP_CLONEBP_GET_CONFIG:
	{
		CLONEBP_CONFIG cfg;
		if (clonebp_get_config(&cfg) != 0)
			return -EINVAL;
		if (copy_to_user((void __user *)arg, &cfg, sizeof(cfg)) != 0)
			return -EFAULT;
		return 0;
	}
	case OP_CLONEBP_GET_RECORDS:
	{
		CLONEBP_RECORDS_REQUEST req;
		CLONEBP_RECORD *recs;
		uint32_t cnt = 0;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (!req.records || req.capacity == 0 || req.capacity > CLONEBP_RECORD_MAX)
			return -EINVAL;
		recs = kcalloc(req.capacity, sizeof(*recs), GFP_KERNEL);
		if (!recs)
			return -ENOMEM;
		if (clonebp_get_records(req.point_index, req.start_index,
					recs, req.capacity, &cnt) != 0) {
			kfree(recs);
			return -EINVAL;
		}
		if (cnt && copy_to_user((void __user *)req.records, recs,
					cnt * sizeof(*recs))) {
			kfree(recs);
			return -EFAULT;
		}
		kfree(recs);
		if (req.count_out && copy_to_user((void __user *)req.count_out,
						  &cnt, sizeof(cnt)))
			return -EFAULT;
		return 0;
	}
	case OP_CLONEBP_CLEAR_RECORDS:
		return clonebp_clear_records(NULL, (int32_t)arg);
	case OP_CLONEBP_REFRESH:
		return clonebp_refresh(NULL);
	case OP_CLONEBP_SET_RECORD:
	{
		CLONEBP_SET_RECORD_REQUEST req;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		return clonebp_set_record(req.pid, req.point_index, &req.point);
	}
	case OP_CLONEBP_DEL:
	{
		CLONEBP_SLOT_REQUEST req;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		return clonebp_del_slot(req.pid, req.slot);
	}
	case OP_CLONEBP_REARM:
	{
		CLONEBP_SLOT_REQUEST req;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		return clonebp_rearm_slot(req.pid, req.slot);
	}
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
		if (!g_sess || !g_sess->bound || !g_sess->task || !g_sess->task->mm)
			return -ENOTCONN;
		mm = g_sess->task->mm;
		if (req.action == PAGE_HOOK_REMOVE)
			return pagehook_remove(mm, req.address);
		if (req.action != PAGE_HOOK_INSTALL)
			return -EINVAL;
		if (!req.patch_buffer || !req.patch_size ||
		    req.patch_size > PAGE_HOOK_PATCH_MAX)
			return -EINVAL;
		/* 同一页不能同时被 clonebp 和 pagehook 挂 */
		if (clonebp_page_armed(req.address))
			return -EBUSY;
		kbuf = kmalloc(req.patch_size, GFP_KERNEL);
		if (!kbuf)
			return -ENOMEM;
		if (copy_from_user(kbuf, (void __user *)req.patch_buffer,
				   req.patch_size)) {
			kfree(kbuf);
			return -EFAULT;
		}
		ret = pagehook_install(mm, req.address, kbuf, req.patch_size);
		kfree(kbuf);
		return ret;
	}
	case OP_HOOK_VIEW:
	{
		HOOK_VIEW_REQUEST req;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (!g_sess || !g_sess->bound || !g_sess->task || !g_sess->task->mm)
			return -ENOTCONN;
		return pagehook_set_view(g_sess->task->mm, req.address, req.view);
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
		int ret;
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (!g_sess || !g_sess->bound || !g_sess->task || !g_sess->task->mm)
			return -ENOTCONN;
		ret = sharemem_alloc(g_sess->task->mm, current->mm,
				     req.size, req.protection, &tva, &cva, &sz);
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
		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (!g_sess || !g_sess->bound)
			return -ENOTCONN;
		return sharemem_free(g_sess->task ? g_sess->task->mm : NULL,
				     req.target_address);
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
	case OP_TOUCH_V2:
		return ks_api_touch_v2((void __user *)arg);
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
	case OP_CLONEBP_TIMING:
	{
		CLONEBP_TIMING_CONFIG in, out;
		if (copy_from_user(&in, (void __user *)arg, sizeof(in)))
			return -EFAULT;
		if (clonebp_set_timing(&in) != 0)
			return -EINVAL;
		if (clonebp_get_timing(&out) != 0)
			return -EINVAL;
		if (copy_to_user((void __user *)arg, &out, sizeof(out)))
			return -EFAULT;
		return 0;
	}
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
	strscpy(g_wind_diag_cb, "-", sizeof(g_wind_diag_cb));
	strscpy(g_wind_diag_ph, "-", sizeof(g_wind_diag_ph));
	strscpy(g_wind_diag_sm, "-", sizeof(g_wind_diag_sm));
	printk("[+] wind driver_entry");
	printk(KERN_INFO "wind: build by 川上富江Tomie | rev=p0fix-paras | transport=%d\n",
	       transport);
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
	ret = wind_sym_init();
	if (ret)
		return ret;
	windcfg_init();
	sharemem_module_init();
	pagehook_module_init();
	if (clonebp_module_init() != 0)
		pr_err("[wind] clonebp init failed\n");
	if (transport == 0) {
		printk(KERN_INFO "wind: transport=0, 只做符号解析, 不建通道\n");
		if (ace_init() != 0)
			pr_warn("[wind] ace init failed\n");
		return 0;
	}
	if (paras_host[0] && strcmp(paras_host, "off"))
		paras_init(paras_host);
	ret = wind_nl_install();
	if (ret) {
		printk(KERN_ERR "wind: netlink 通道失败 %d\n", ret);
		wind_sym_exit();
		return ret;
	}
	if (windcfg_hide_driver_on())
		wind_modhide_init();
	ks_api_init();
	return 0;
}
static void __exit driver_unload(void)
{
	wind_modhide_restore();
	WRITE_ONCE(g_wind_unloading, true);
	synchronize_rcu();
	printk("[+] wind: unload start\n");
	windcfg_exit();
	printk("[+] wind: -cfg\n");
	wind_modhide_exit();
	printk("[+] wind: -modhide\n");
	unhide_all();
	printk("[+] wind: -hide\n");
	ace_exit();
	printk("[+] wind: -ace\n");
	ks_api_exit();
	printk("[+] wind: -ks\n");
	sharemem_module_exit();
	pagehook_module_exit();
	clonebp_module_exit();
	printk("[+] wind: -clonebp\n");
	printk("[+] wind driver_unload");
	gyro_remove();
	printk("[+] wind: -gyro\n");
	kgsl_hook_remove();
	printk("[+] wind: -kgsl\n");
	printk("[+] wind: wait rcu\n");
	synchronize_rcu();
	paras_exit();
	printk("[+] wind: -paras\n");
	wind_nl_remove();
	printk("[+] wind: -nl\n");
	wind_map_cache_purge();
	printk("[+] wind: -maps\n");
	if (g_sess) {
		session_destroy(g_sess);
		g_sess = NULL;
	}
	wind_sym_exit();
	printk("[+] wind: unload done\n");
}
module_init(driver_entry);
module_exit(driver_unload);
MODULE_DESCRIPTION("Wind Linux driver - kernel driver for all devices.");
MODULE_LICENSE("GPL");
MODULE_AUTHOR("川上富江Tomie");
MODULE_AUTHOR("TomieNian-阿念");
MODULE_VERSION("2026.11");
