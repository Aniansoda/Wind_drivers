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
#include "wrpbp.h"
#include "touch.h"
#include "modhide.h"
#include <linux/rcupdate.h>

/* 卸载中标志: 所有 kprobe / perf 回调看到它立刻返回。
 * 定义必须放在 include 之后: 前面用到 bool 会缺类型。 */
bool g_wind_unloading;


static struct driver_session *g_sess; /* 全局单例会话 */

/* 通讯通道: 只保留 netlink 私有协议。transport=0 仅做符号解析(诊断档)。 */
/* 最近一次卸载时 PTE 还原的诊断信息, 通过
 * /sys/module/wind/parameters/diag 读出来 (0444, 不需要 dmesg 权限)。 */
/* 这三个缓冲区由 comm.h 以 weak 方式定义 (未初始化时显示 "uninit")。
 * 这里不能再定义一次: entry.c 已经 include 了 comm.h, 同一编译单元里
 * 出现两个定义就是 redefinition。需要初始化就在 driver_entry 里改。 */

/*
 * 诊断文本生成。sysfs 的 diag 和 netlink 的 OP_DIAG 共用这一份。
 *
 * 为什么必须走 netlink: 模块自隐藏 (modhide) 会把 /sys/module/wind 整个摘掉,
 * 此时 /sys/module/wind/parameters/diag 根本不存在。隐藏是本驱动的默认行为
 * (hide_driver 默认开), 所以诊断不能只依赖 sysfs。
 */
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
	extern void wind_touch_stats(int *bound, unsigned long *injects,
				     unsigned long *rejects);
	int t_bound = 0;
	unsigned long t_inj = 0, t_rej = 0;
	u64 pr = 0, pb = 0;

	wind_touch_stats(&t_bound, &t_inj, &t_rej);

	paras_stats(&pr, &pb);

	/* 注意: 格式字符串的占位符数量必须和下面参数一一对应。
	 * 之前 hide 段少了 entry= 字段, 导致后面 paras 的 host/reqs/bad
	 * 全部错位, diag 打出 host=(null) 和一堆垃圾数。 */
	return snprintf(buf, len,
			"clonebp: %s\npagehook: %s\nsharemem: %s\n"
			"hide: mode=%d probes=%d entry=%llu calls=%llu hits=%llu\n"
			"paras: host=%s(%d) hooks=%d reqs=%llu bad=%llu\n"
			"modhide: %d\nwrpbp: observe_only=%d\n"
			"touch: bound=%d injects=%lu rejects=%lu\n",
			g_wind_diag_cb, g_wind_diag_ph, g_wind_diag_sm,
			wind_hide_mode_get(), g_wind_hide_probes,
			g_wind_hide_entry, g_wind_hide_calls, g_wind_hide_hits,
			paras_host_name(), paras_host_id(), paras_hooks(), pr, pb,
			wind_modhide_state(), wrpbp_is_observe_only() ? 1 : 0,
			t_bound, t_inj, t_rej);
}

static int wind_diag_get(char *buf, const struct kernel_param *kp)
{
	(void)kp;
	return wind_diag_format(buf, PAGE_SIZE);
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

/* netlink 通道唯一入口: 直接转 dispatch_ioctl */
long wind_dispatch_ioctl(unsigned int cmd, unsigned long arg);

static long dispatch_ioctl(unsigned int cmd, unsigned long arg)
{
	COPY_MEMORY cm;
	MODULE_BASE mb;
	MODE_REQUEST mode_req;
	char name[0x100] = {0};

	/* 需要"已绑定目标会话"的操作。旧代码在未绑定时直接拿 g_sess->task 去取 mm,
	 * 只要用户态先发一条 READ/MODULE_BASE 就是 NULL deref → 内核 panic。
	 * 这里统一挡在 -ENOTCONN, 不再往下面走。 */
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
		/* 0/1 与负数都不是合法用户进程: 0 会撞到内核线程, 1 是 init。
		 * 绑定失败就返回 -ESRCH, 绝不把一个没有 mm 的 task 缓存进会话。 */
		if (pid <= 1)
			return -EINVAL;
		/* 打点: BIND 是用户态连接后第一条 op, 一旦它在驱动里炸,
		 * pstore 里能看到这条就知道死在 session_bind 之前还是之后。 */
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
		/* 绑上之后按刷入器配置做反检测/隐藏。
		 * pid 是用户态传进来的, 驱动不自己找游戏。 */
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
		/* 刷入器装了 gyro=0: 陀螺仪控制整体关闭, 用户态再调也不放行 */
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

	/* ---- 克隆页断点 (同 VA 双物理页, 不占 BRP/WRP) ---- */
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
	/* ---- 内核级触摸注入 ---- */
	case OP_TOUCH_BIND:
	{
		TOUCH_BIND_REQ req;

		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		req.name[sizeof(req.name) - 1] = 0;   /* 强制以 NUL 结尾 */
		return wind_touch_bind(req.name);
	}
	case OP_TOUCH_INJECT:
	{
		TOUCH_INJECT_REQ req;

		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		return wind_touch_inject(req.action, req.x, req.y);
	}
	case OP_TOUCH_UNBIND:
		wind_touch_unbind();
		return 0;

	/* ---- 诊断: 不依赖 sysfs, 隐藏后仍可读 ---- */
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
		/* 连同结尾 NUL 一起拷, 用户态直接当字符串用 */
		if (copy_to_user((void __user *)arg, kbuf,
				 (size_t)n + 1 > WIND_DIAG_MAX
					 ? WIND_DIAG_MAX : (size_t)n + 1)) {
			kfree(kbuf);
			return -EFAULT;
		}
		kfree(kbuf);
		return n;
	}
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

	/* ---- 模块自隐藏 ---- */
	case OP_WRPBP_SET_OB:
		wrpbp_set_observe_only(arg ? true : false);
		return 0;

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

	/* ---- WRP 数据断点 (观察点 + 命中即写回 + 浮点寄存器) ---- */
	case OP_WRPBP_SET:
		return wrpbp_set_pid((uint32_t)0, (const void __user *)arg);
	case OP_WRPBP_REMOVE:
		return wrpbp_remove();
	case OP_WRPBP_GET_CONFIG:
	{
		WRPBP_CONFIG cfg;

		if (wrpbp_get_config(&cfg) != 0)
			return -EINVAL;
		if (copy_to_user((void __user *)arg, &cfg, sizeof(cfg)) != 0)
			return -EFAULT;
		return 0;
	}
	case OP_WRPBP_GET_RECORDS:
	{
		WRPBP_RECORDS_REQUEST req;
		HWBP_RECORD *recs;
		uint32_t cnt = 0;

		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		if (!req.records || req.capacity == 0 || req.capacity > WRPBP_RECORD_MAX)
			return -EINVAL;
		recs = kcalloc(req.capacity, sizeof(*recs), GFP_KERNEL);
		if (!recs)
			return -ENOMEM;
		if (wrpbp_get_records(req.point_index, req.start_index,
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
	case OP_WRPBP_SET_VEC:
	{
		WRPBP_VEC_REQUEST req;

		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		return wrpbp_set_vec(req.point_index, req.enable, req.x, req.y,
				     req.z, req.mask);
	}
	case OP_WRPBP_SET_FREGS:
	{
		WRPBP_FREGS_REQUEST req;

		if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
			return -EFAULT;
		return wrpbp_set_fregs(&req);
	}
	case OP_WRPBP_CLEAR_RECORDS:
		return wrpbp_clear_records((int32_t)arg);

	default:
		return -ENOTTY;
	}
}

/* netlink 通道唯一入口 */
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
	/* 编译期结构体偏移打点。
	 * 厂商内核的 config 会改 struct task_struct / struct inode 的布局,
	 * 而本模块里 task->mm、current->mm->task_size、inode->i_fop 都是按
	 * 编译期偏移直接取字段的。这两个数一比就知道偏移对不对:
	 *   task_struct.mm 在设备 BTF 里的值  vs  这里打出来的值
	 * 不一致就必须改成走导出函数(get_task_mm / get_pid_task), 不能再碰字段。 */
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

	/* 刷入器配置: 反 ACE 各项默认全开, 目标进程由内核自己扫 task 绑定。
	 * 放在 sym_init 之后 —— 它要用 kallsyms 和 ace/kgsl 的入口。 */
	windcfg_init();

	/* clonebp 的 g_cb_points 必须无条件初始化: transport 默认 3 时
	 * 不走 transport==0 分支, 若只在分支里 init, g_cb_points 保持 NULL,
	 * clonebp_set -> cb_alloc_point 解引用 NULL -> OOPS/看门狗重启。 */
	sharemem_module_init();
	pagehook_module_init();
	if (clonebp_module_init() != 0)
		pr_err("[wind] clonebp init failed\n");
	wrpbp_module_init();
	printk("[+] wind: -wrpbp\n");

	if (transport == 0) {
		printk(KERN_INFO "wind: transport=0, 只做符号解析, 不建通道\n");
		if (ace_init() != 0)
			pr_warn("[wind] ace init failed\n");
		return 0;
	}

	/* 寄生通道在 netlink 之后挂: dispatch 是同一个入口, 两条通道可共存 */
	if (paras_host[0] && strcmp(paras_host, "off"))
		paras_init(paras_host);

	ret = wind_nl_install();
	if (ret) {
		printk(KERN_ERR "wind: netlink 通道失败 %d\n", ret);
		wind_sym_exit();
		return ret;
	}

	/*
	 * 自隐藏放最后: 必须等 netlink 通道建好, 否则隐藏后就没有任何
	 * 用户态入口可以调 OP_MODULE_SHOW 恢复, rmmod 会永久失败。
	 * 由 windcfg 的 hide_driver 开关控制 (hide_driver=0 时不隐藏)。
	 */
	if (windcfg_hide_driver_on())
		wind_modhide_init();
	return 0;
}

static void __exit driver_unload(void)
{
	/* 已经从 module 链表摘除的话, 正常 rmmod 根本走不到这里; 但要能卸载
	 * 必须先 OP_MODULE_SHOW 恢复。这里再兜一次, 保证模块参数恢复。 */
	wind_modhide_restore();
	WRITE_ONCE(g_wind_unloading, true);
	synchronize_rcu();
	printk("[+] wind: unload start\n");
	windcfg_exit();
	printk("[+] wind: -cfg\n");
	wind_touch_exit();
	printk("[+] wind: -touch\n");
	wind_modhide_exit();
	printk("[+] wind: -modhide\n");
	/* hide.c 的 kp_filldir 在 windcfg_init 里因 hide_driver/oppo 后门被注册,
	 * windcfg_exit 只清 g_bound_tgid 不摘它。这里必须 unregister, 否则模块
	 * text 释放后 filldir64 的 kprobe 还指向已释放的 handler, 下一次任何进程
	 * 列目录(getdents64)即 OOPS 重启。hide_driver/hide_pid 默认全开,
	 * 每次 insmod 必注册, 所以 rmmod 是必现的。 */
	unhide_all();
	printk("[+] wind: -hide\n");
	ace_exit();
	printk("[+] wind: -ace\n");
	sharemem_module_exit();
	pagehook_module_exit();
	clonebp_module_exit();
	printk("[+] wind: -clonebp\n");
	wrpbp_module_exit();
	printk("[+] wind: -wrpbp\n");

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
