#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/cdev.h>
#include <linux/miscdevice.h>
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
#include "comm.h"
#include "ace.h"
#include "windcfg.h"
#include "memory.h"
#include "process.h"
#include "kgsl.h"
#include "gyro.h"
#include "sym.h"
#include "nlcomm.h"
#include "clonebp.h"
#include "pagehook.h"
#include "sharemem.h"
#include "wrpbp.h"
#include <linux/rcupdate.h>

bool g_wind_unloading;

#define HOOK_PATH "/dev/null"

static struct file_operations *g_null_fops;
static long (*g_null_ioctl)(struct file *, unsigned int, unsigned long);
static int  (*g_null_mmap)(struct file *, struct vm_area_struct *);

static struct driver_session *g_sess;

static bool install_hook = true;
module_param(install_hook, bool, 0644);
MODULE_PARM_DESC(install_hook, "install /dev/null fops hook at load time");

static bool allow_fops_hook = false;
module_param(allow_fops_hook, bool, 0644);
MODULE_PARM_DESC(allow_fops_hook,
	"1=允许在 netlink/misc 都失败时回退到改 /dev/null inode->i_fop; 默认 0");

static int hook_level = 2;
module_param(hook_level, int, 0644);
MODULE_PARM_DESC(hook_level, "0=off 1=fops redirect only 2=redirect+ioctl/mmap 3=keep orig .open");

static int transport = 3;
module_param(transport, int, 0644);
MODULE_PARM_DESC(transport, "3=netlink 2=misc chardev 1=/dev/null i_fop");

static inline bool is_wind_cmd(unsigned int cmd)
{
	return (cmd & 0xFFFF0000u) == (WIND_OP_BASE & 0xFFFF0000u);
}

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
			pr_warn("wind: BIND pid=%d 失败\n", pid);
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

long wind_dispatch_ioctl(unsigned int cmd, unsigned long arg)
{
	return dispatch_ioctl(cmd, arg);
}

static long hooked_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	if (!is_wind_cmd(cmd)) {
		if (g_null_ioctl)
			return g_null_ioctl(file, cmd, arg);
		return -ENOTTY;
	}
	return dispatch_ioctl(cmd, arg);
}

static int hooked_mmap(struct file *file, struct vm_area_struct *vma)
{
	uintptr_t target_va;
	u64 pgoff;

	(void)file;
	if (!vma || !vma->vm_file)
		return -EINVAL;
	if (!g_sess || !g_sess->bound)
		return -ESRCH;

	pgoff = (u64)vma->vm_pgoff << PAGE_SHIFT;
	target_va = (uintptr_t)pgoff;
	return mmap_process_memory(g_sess, vma, target_va, vma->vm_end - vma->vm_start);
}

static const struct file_operations g_wind_dev_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = hooked_ioctl,
	.mmap = hooked_mmap,
};

static struct miscdevice g_wind_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "windc",
	.fops = &g_wind_dev_fops,
	.mode = 0600,
};

static bool g_misc_registered;

static int wind_misc_install(void)
{
	int ret = wind_misc_register(&g_wind_misc);

	if (ret) {
		printk(KERN_ERR "wind: misc_register 失败 %d\n", ret);
		return ret;
	}
	g_misc_registered = true;
	printk(KERN_INFO "wind: misc 设备已注册 name=%s minor=%u, 用户态 mknod PATH c 10 %u\n",
	       g_wind_misc.name, g_wind_misc.minor, g_wind_misc.minor);
	return 0;
}

static void wind_misc_remove(void)
{
	if (!g_misc_registered)
		return;
	wind_misc_deregister(&g_wind_misc);
	g_misc_registered = false;
	printk(KERN_INFO "wind: misc 设备已注销\n");
}

static struct file_operations g_wind_fops;
static const struct file_operations *g_inode_fop_orig;
static struct inode *g_null_inode;

static void hook_remove(void);

static int hook_install(void)
{
	const struct file_operations *real_fops;
	struct inode *inode;
	struct file *f;
	int ret = 0;

	f = wind_filp_open(HOOK_PATH, O_RDONLY, 0);
	if (IS_ERR(f)) {
		ret = PTR_ERR(f);
		printk(KERN_ERR "wind: filp_open %s failed %d\n", HOOK_PATH, ret);
		return ret;
	}

	inode = f->f_inode;
	real_fops = f->f_op;
	if (!inode || !real_fops) {
		printk(KERN_ERR "wind: 取不到 %s 的 fops/inode\n", HOOK_PATH);
		filp_close(f, NULL);
		return -EIO;
	}

	g_null_fops = (struct file_operations *)real_fops;
	g_null_ioctl = real_fops->unlocked_ioctl;
	g_null_mmap  = real_fops->mmap;

	memcpy(&g_wind_fops, real_fops, sizeof(g_wind_fops));
	if (hook_level != 3)
		g_wind_fops.open = NULL;
	if (hook_level >= 2) {
		g_wind_fops.unlocked_ioctl = hooked_ioctl;
		g_wind_fops.mmap = hooked_mmap;
	} else if (hook_level == 1) {
		printk(KERN_INFO "wind: hook_level=1, 只重定向 fops, 不覆盖 ioctl/mmap\n");
	} else if (hook_level == 3) {
		printk(KERN_INFO "wind: hook_level=3, 保留原 .open, 通道不生效(仅诊断)\n");
	}
	g_wind_fops.owner = NULL;

	g_inode_fop_orig = inode->i_fop;
	g_null_inode = inode;

	WRITE_ONCE(inode->i_fop, &g_wind_fops);

	printk(KERN_INFO "wind: i_fop hooked inode=%px orig=%px real=%px new=%px\n",
	       inode, g_inode_fop_orig, real_fops, &g_wind_fops);

	filp_close(f, NULL);

	if (hook_level == 3) {
		printk(KERN_INFO "wind: hook_level=3 诊断档, 跳过自检\n");
		return 0;
	}

	f = wind_filp_open(HOOK_PATH, O_RDONLY, 0);
	if (IS_ERR(f)) {
		printk(KERN_ERR "wind: 自检 filp_open 失败 %ld, 回滚\n", PTR_ERR(f));
		hook_remove();
		return 0;
	}
	if (f->f_op != &g_wind_fops) {
		printk(KERN_ERR "wind: 自检未命中 (f_op=%px), 回滚\n",
		       (void *)f->f_op);
		filp_close(f, NULL);
		hook_remove();
		return 0;
	}
	filp_close(f, NULL);
	printk(KERN_INFO "wind: 自检通过, /dev/null 已指向 wind fops\n");
	return 0;
}

static void hook_remove(void)
{
	struct file *f;

	if (!g_null_fops || !g_inode_fop_orig)
		return;

	f = wind_filp_open(HOOK_PATH, O_RDONLY, 0);
	if (IS_ERR(f)) {
		printk(KERN_ERR "wind: 恢复失败 filp_open %ld —— 卸载前必须重启\n",
		       PTR_ERR(f));
		return;
	}

	if (f->f_inode && f->f_inode == g_null_inode)
		WRITE_ONCE(f->f_inode->i_fop, g_inode_fop_orig);
	filp_close(f, NULL);

	printk(KERN_INFO "wind: i_fop restored\n");
	g_null_inode = NULL;
	g_inode_fop_orig = NULL;
	g_null_fops = NULL;
}

static int __init driver_entry(void)
{
	int ret;

	printk("[+] wind driver_entry");
	printk(KERN_INFO "wind: build by 阿念Tomie | transport=%d hook_level=%d install_hook=%d\n",
	       transport, hook_level, (int)install_hook);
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
	printk(KERN_INFO "wind: layout2 mm_struct.pgd=%zu\n",
	       offsetof(struct mm_struct, pgd));
	ret = wind_sym_init();
	if (ret)
		return ret;

	windcfg_init();

	sharemem_module_init();
	pagehook_module_init();
	if (clonebp_module_init() != 0)
		pr_err("[wind] clonebp init failed\n");
	wrpbp_module_init();
	printk("[+] wind: -wrpbp\n");

	if (transport == 0) {
		if (ace_init() != 0)
			pr_warn("[wind] ace init failed\n");
		return 0;
	}
	if (!install_hook || hook_level <= 0)
		printk(KERN_INFO "wind: install_hook=%d hook_level=%d\n",
		       (int)install_hook, hook_level);

	if (transport == 3) {
		ret = wind_nl_install();
		if (!ret)
			return 0;
		printk(KERN_WARNING "wind: netlink 通道失败 %d\n", ret);
		transport = 2;
	}

	if (transport == 2) {
		ret = wind_misc_install();
		if (!ret)
			return 0;
		if (!allow_fops_hook) {
			printk(KERN_WARNING "wind: misc 通道失败 %d, 且 allow_fops_hook=0, "
			       "不回退 transport=1\n", ret);
			return 0;
		}
		printk(KERN_WARNING "wind: misc 通道失败 %d\n", ret);
		transport = 1;
	}

	if (transport == 1) {
		if (!install_hook || hook_level <= 0) {
			printk(KERN_INFO "wind: install_hook=%d hook_level=%d, 跳过 /dev/null fops hook\n",
			       (int)install_hook, hook_level);
			return 0;
		}
		ret = hook_install();
		if (ret) {
			wind_sym_exit();
			return ret;
		}
		if (!g_null_fops)
			printk(KERN_WARNING "wind: 已加载但通讯通道未建立, 见上方报错\n");
	}

	return 0;
}

static void __exit driver_unload(void)
{
	WRITE_ONCE(g_wind_unloading, true);
	synchronize_rcu();
	printk("[+] wind: unload start\n");
	windcfg_exit();
	printk("[+] wind: -cfg\n");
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
	wind_nl_remove();
	printk("[+] wind: -nl\n");
	wind_map_cache_purge();
	printk("[+] wind: -maps\n");
	wind_misc_remove();
	printk("[+] wind: -misc\n");
	hook_remove();
	printk("[+] wind: -hook\n");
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
MODULE_AUTHOR("阿念Tomie");
MODULE_VERSION("2026.12");