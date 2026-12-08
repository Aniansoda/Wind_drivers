#ifdef pr_fmt
#undef pr_fmt
#endif
#define pr_fmt(fmt) KBUILD_MODNAME ": gyro: " fmt

#include <linux/build_bug.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/pid.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/uprobes.h>
#include <linux/version.h>

#include "ks_abi.h"
#include "ks_gyro.h"

#ifndef __aarch64__
#error "KS gyro uprobe requires ARM64"
#endif

#define KS_GYRO_SS_PATH "/system/lib64/libsensorservice.so"

#define KS_GYRO_TYPE_OFFSET    0x0c
#define KS_GYRO_AIDL_X_OFFSET  0x18
#define KS_GYRO_HIDL_X_OFFSET  0x10

#define KS_GYRO_SIZE_CHECK(tag, type, n) \
	typedef char ks_gyro_size_##tag[(sizeof(type) == (n)) ? 1 : -1]

KS_GYRO_SIZE_CHECK(setup, struct ks_gyro_setup_req, 16);
KS_GYRO_SIZE_CHECK(motion, struct ks_gyro_motion_req, 16);
KS_GYRO_SIZE_CHECK(state, struct ks_gyro_state, 32);

struct ks_gyro_runtime {
	spinlock_t lock;

	bool registered;
	struct pid *owner_pid;
	int sensor_api;
	int convert_offset;

	bool motion_enabled;
	u32 mot_fx_bits;
	u32 mot_fy_bits;

	u32 raw_x_bits;
	u32 raw_y_bits;
	u64 captured;

	struct uprobe_consumer consumer;
#if KS_GYRO_UPROBE_NEW_API
	struct uprobe *uprobe;
#else
	struct inode *inode;
#endif
};

static struct ks_gyro_runtime g_gyro;
static DEFINE_MUTEX(g_gyro_lifecycle_lock);

static u32 ks_gyro_float_bits_add(u32 a, u32 b)
{
	u32 sign_a = a & 0x80000000U;
	u32 sign_b = b & 0x80000000U;
	int ea = (int)((a >> 23) & 0xffU);
	int eb = (int)((b >> 23) & 0xffU);
	u64 ma = a & 0x7fffffU;
	u64 mb = b & 0x7fffffU;
	u64 big, small, m;
	int e, shift;
	u32 sign;

	if (!(a & 0x7fffffffU))
		return b;
	if (!(b & 0x7fffffffU))
		return a;
	if (ea == 0xff)
		return a;
	if (eb == 0xff)
		return b;

	if (ea) {
		ma |= 0x800000U;
	} else {
		int sh = 0;

		while (ma && !(ma & 0x800000U)) {
			ma <<= 1;
			sh++;
		}
		if (!ma)
			return b;
		ea = 1 - sh;
	}
	if (eb) {
		mb |= 0x800000U;
	} else {
		int sh = 0;

		while (mb && !(mb & 0x800000U)) {
			mb <<= 1;
			sh++;
		}
		if (!mb)
			return a;
		eb = 1 - sh;
	}

	if (eb > ea) {
		int t = ea;
		u32 ts = sign_a;
		u64 tm = ma;

		ea = eb;
		eb = t;
		sign_a = sign_b;
		sign_b = ts;
		ma = mb;
		mb = tm;
	}

	big = ma << 4;
	shift = ea - eb;
	if (shift > 31) {
		small = 1;
	} else if (shift) {
		m = mb << 4;
		small = m >> shift;
		if (m & ((1ULL << shift) - 1))
			small |= 1;
	} else {
		small = mb << 4;
	}
	e = ea;

	if (sign_a == sign_b) {
		m = big + small;
		sign = sign_a;
		if (m & (1ULL << 28)) {
			m = (m >> 1) | (m & 1);
			e++;
		}
		big = m;
	} else {
		if (big > small) {
			big -= small;
			sign = sign_a;
		} else if (big < small) {
			big = small - big;
			sign = sign_b;
		} else {
			return 0;
		}
	}

	if (!big)
		return sign;

	while (!(big & (1ULL << 27))) {
		big <<= 1;
		e--;
	}

	{
		u64 half = (big >> 3) & 1U;
		bool rest = (big & 0x7U) != 0;

		m = big >> 4;
		if (half && (rest || (m & 1)))
			m++;
		if (m & 0x1000000U) {
			m >>= 1;
			e++;
		}
		big = m;
	}

	if (e >= 255)
		return sign | 0x7f800000U;
	if (e <= 0)
		return sign;

	return sign | ((u32)e << 23) | ((u32)big & 0x7fffffU);
}

#if KS_GYRO_UPROBE_HANDLER_DATA
static int ks_gyro_uprobe_handler(struct uprobe_consumer *consumer,
				   struct pt_regs *regs, __u64 *data)
#else
static int ks_gyro_uprobe_handler(struct uprobe_consumer *consumer,
				   struct pt_regs *regs)
#endif
{
	struct ks_gyro_runtime *gyro;
	unsigned long flags;
	unsigned long event_address;
	int sensor_type = 0;
	int sensor_api, vec_off;
	bool motion_enabled;
	u32 mot[2];
	u32 raw[2], out[2];

	if (!regs)
		return 0;

	gyro = container_of(consumer, struct ks_gyro_runtime, consumer);

	spin_lock_irqsave(&gyro->lock, flags);
	motion_enabled = gyro->motion_enabled;
	sensor_api = gyro->sensor_api;
	mot[0] = gyro->mot_fx_bits;
	mot[1] = gyro->mot_fy_bits;
	spin_unlock_irqrestore(&gyro->lock, flags);

	if (!motion_enabled)
		return 0;

	event_address = regs->regs[0];
	if (copy_from_user(&sensor_type,
			   (const void __user *)(event_address +
						 KS_GYRO_TYPE_OFFSET),
			   sizeof(sensor_type)))
		return 0;

	if (sensor_type != KS_GYRO_SENSOR_TYPE_GYRO)
		return 0;

	vec_off = (sensor_api == KS_GYRO_API_AIDL) ?
		  KS_GYRO_AIDL_X_OFFSET : KS_GYRO_HIDL_X_OFFSET;

	if (copy_from_user(raw, (const void __user *)(event_address + vec_off),
			   2 * sizeof(u32)))
		return 0;

	WRITE_ONCE(gyro->raw_x_bits, raw[0]);
	WRITE_ONCE(gyro->raw_y_bits, raw[1]);
	WRITE_ONCE(gyro->captured, gyro->captured + 1);

	out[0] = ks_gyro_float_bits_add(raw[0], mot[0]);
	out[1] = ks_gyro_float_bits_add(raw[1], mot[1]);

	if (copy_to_user((void __user *)(event_address + vec_off), out,
			 2 * sizeof(u32)))
		return 0;

	return 0;
}

typedef typeof(kern_path) *ks_gyro_kern_path_t;
typedef typeof(path_put) *ks_gyro_path_put_t;
typedef typeof(kallsyms_lookup_name) *ks_gyro_kallsyms_t;
typedef typeof(uprobe_register) *ks_gyro_uprobe_register_t;
#if KS_GYRO_UPROBE_NEW_API
typedef typeof(uprobe_unregister_nosync) *ks_gyro_uprobe_unreg_nosync_t;
typedef typeof(uprobe_unregister_sync) *ks_gyro_uprobe_unreg_sync_t;
#else
typedef typeof(uprobe_unregister) *ks_gyro_uprobe_unregister_t;
#endif

static ks_gyro_kallsyms_t		p_kallsyms_lookup_name;
static ks_gyro_kern_path_t		p_kern_path;
static ks_gyro_path_put_t		p_path_put;
static ks_gyro_uprobe_register_t	p_uprobe_register;
#if KS_GYRO_UPROBE_NEW_API
static ks_gyro_uprobe_unreg_nosync_t	p_uprobe_unregister_nosync;
static ks_gyro_uprobe_unreg_sync_t	p_uprobe_unregister_sync;
#else
static ks_gyro_uprobe_unregister_t	p_uprobe_unregister;
#endif
static bool gyro_symbols_ready;

static const char s_sym_kln[] = "kallsyms_lookup_name";
static const char s_sym_kp[]  = "kern_path";
static const char s_sym_pp[]  = "path_put";
static const char s_sym_ur[]  = "uprobe_register";
#if KS_GYRO_UPROBE_NEW_API
static const char s_sym_un[]  = "uprobe_unregister_nosync";
static const char s_sym_us[]  = "uprobe_unregister_sync";
#else
static const char s_sym_uu[]  = "uprobe_unregister";
#endif

static struct kprobe g_gyro_kp_klookup;

static int ks_gyro_resolve_symbols(void)
{
	int ret;

	if (gyro_symbols_ready)
		return 0;

	if (p_kallsyms_lookup_name)
		goto resolve_rest;

	memset(&g_gyro_kp_klookup, 0, sizeof(g_gyro_kp_klookup));
	g_gyro_kp_klookup.symbol_name = s_sym_kln;

	ret = register_kprobe(&g_gyro_kp_klookup);
	if (ret) {
		pr_err("kprobe kallsyms_lookup_name failed: %d\n", ret);
		return ret;
	}
	p_kallsyms_lookup_name =
		(ks_gyro_kallsyms_t)g_gyro_kp_klookup.addr;
	unregister_kprobe(&g_gyro_kp_klookup);

	if (!p_kallsyms_lookup_name)
		return -ENOENT;

resolve_rest:
	p_kern_path = (ks_gyro_kern_path_t)
		p_kallsyms_lookup_name(s_sym_kp);
	p_path_put = (ks_gyro_path_put_t)
		p_kallsyms_lookup_name(s_sym_pp);
	p_uprobe_register = (ks_gyro_uprobe_register_t)
		p_kallsyms_lookup_name(s_sym_ur);
#if KS_GYRO_UPROBE_NEW_API
	p_uprobe_unregister_nosync = (ks_gyro_uprobe_unreg_nosync_t)
		p_kallsyms_lookup_name(s_sym_un);
	p_uprobe_unregister_sync = (ks_gyro_uprobe_unreg_sync_t)
		p_kallsyms_lookup_name(s_sym_us);
	if (!p_uprobe_unregister_nosync || !p_uprobe_unregister_sync)
		pr_warn("unregister (nosync/sync) unresolved\n");
#else
	p_uprobe_unregister = (ks_gyro_uprobe_unregister_t)
		p_kallsyms_lookup_name(s_sym_uu);
	if (!p_uprobe_unregister)
		pr_warn("uprobe_unregister unresolved\n");
#endif

	if (!p_kern_path || !p_path_put || !p_uprobe_register
#if KS_GYRO_UPROBE_NEW_API
	    || !p_uprobe_unregister_nosync || !p_uprobe_unregister_sync
#else
	    || !p_uprobe_unregister
#endif
	) {
		pr_err("uprobe symbols unresolved\n");
		return -ENOENT;
	}

	gyro_symbols_ready = true;
	pr_info("uprobe symbols resolved\n");
	return 0;
}

static bool ks_gyro_owner_is_current_locked(void)
{
	return g_gyro.owner_pid && g_gyro.owner_pid == task_tgid(current);
}

static bool ks_gyro_owner_alive_locked(void)
{
	struct task_struct *task;
	bool alive = false;

	if (!g_gyro.owner_pid)
		return false;

	rcu_read_lock();
	task = pid_task(g_gyro.owner_pid, PIDTYPE_TGID);
	if (task)
		alive = pid_alive(task);
	rcu_read_unlock();
	return alive;
}

static void ks_gyro_clear_state_locked(void)
{
	struct pid *owner;
	unsigned long flags;
#if !KS_GYRO_UPROBE_NEW_API
	struct inode *inode;
#endif

	spin_lock_irqsave(&g_gyro.lock, flags);
	owner = g_gyro.owner_pid;
	g_gyro.owner_pid = NULL;
	g_gyro.registered = false;
	g_gyro.sensor_api = 0;
	g_gyro.convert_offset = 0;
	g_gyro.motion_enabled = false;
	g_gyro.mot_fx_bits = 0;
	g_gyro.mot_fy_bits = 0;
	g_gyro.raw_x_bits = 0;
	g_gyro.raw_y_bits = 0;
	g_gyro.captured = 0;
#if KS_GYRO_UPROBE_NEW_API
	g_gyro.uprobe = NULL;
#else
	inode = g_gyro.inode;
	g_gyro.inode = NULL;
#endif
	spin_unlock_irqrestore(&g_gyro.lock, flags);

	if (owner)
		put_pid(owner);
#if !KS_GYRO_UPROBE_NEW_API
	if (inode)
		iput(inode);
#endif
	memset(&g_gyro.consumer, 0, sizeof(g_gyro.consumer));
}

static void ks_gyro_stop_motion_locked(void)
{
	unsigned long flags;

	spin_lock_irqsave(&g_gyro.lock, flags);
	g_gyro.motion_enabled = false;
	g_gyro.mot_fx_bits = 0;
	g_gyro.mot_fy_bits = 0;
	spin_unlock_irqrestore(&g_gyro.lock, flags);
}

static int ks_gyro_register_uprobe_locked(int convert_offset, int sensor_api)
{
	struct path path;
	struct inode *inode;
	struct pid *owner;
	unsigned long flags;
#if KS_GYRO_UPROBE_NEW_API
	struct uprobe *uprobe;
#else
	struct inode *inode_ref;
#endif
	int result;

	if (!gyro_symbols_ready)
		return -EOPNOTSUPP;
	if (convert_offset <= 0)
		return -EINVAL;
	if (sensor_api != KS_GYRO_API_AIDL && sensor_api != KS_GYRO_API_HIDL)
		return -EINVAL;
	if (g_gyro.registered)
		return -EBUSY;

	owner = get_pid(task_tgid(current));
	if (!owner)
		return -ESRCH;

	spin_lock_irqsave(&g_gyro.lock, flags);
	g_gyro.sensor_api = sensor_api;
	g_gyro.convert_offset = convert_offset;
	g_gyro.owner_pid = owner;
	spin_unlock_irqrestore(&g_gyro.lock, flags);

	result = p_kern_path(KS_GYRO_SS_PATH, LOOKUP_FOLLOW, &path);
	if (result) {
		ks_gyro_clear_state_locked();
		return result;
	}

	inode = d_backing_inode(path.dentry);
	if (!inode) {
		p_path_put(&path);
		ks_gyro_clear_state_locked();
		return -ENODEV;
	}

	memset(&g_gyro.consumer, 0, sizeof(g_gyro.consumer));
	g_gyro.consumer.handler = ks_gyro_uprobe_handler;

#if KS_GYRO_UPROBE_NEW_API
	uprobe = p_uprobe_register(inode, convert_offset, 0, &g_gyro.consumer);
	result = PTR_ERR_OR_ZERO(uprobe);
#else
	result = p_uprobe_register(inode, convert_offset, &g_gyro.consumer);
#endif
	if (result) {
		p_path_put(&path);
		ks_gyro_clear_state_locked();
		return result;
	}

#if KS_GYRO_UPROBE_NEW_API
	spin_lock_irqsave(&g_gyro.lock, flags);
	g_gyro.uprobe = uprobe;
#else
	inode_ref = igrab(inode);
	if (!inode_ref) {
		p_uprobe_unregister(inode, convert_offset, &g_gyro.consumer);
		p_path_put(&path);
		ks_gyro_clear_state_locked();
		return -ENODEV;
	}
	spin_lock_irqsave(&g_gyro.lock, flags);
	g_gyro.inode = inode_ref;
#endif
	g_gyro.registered = true;
	spin_unlock_irqrestore(&g_gyro.lock, flags);
	p_path_put(&path);

	pr_info("uprobe registered on %s off=0x%x api=%d\n",
		KS_GYRO_SS_PATH, convert_offset, sensor_api);
	return 0;
}

static int ks_gyro_unregister_uprobe_locked(void)
{
	unsigned long flags;
#if !KS_GYRO_UPROBE_NEW_API
	struct inode *inode;
#endif

	if (!g_gyro.registered)
		return 0;

#if KS_GYRO_UPROBE_NEW_API
	if (!p_uprobe_unregister_nosync || !p_uprobe_unregister_sync ||
	    !g_gyro.uprobe)
		return -EOPNOTSUPP;
	p_uprobe_unregister_nosync(g_gyro.uprobe, &g_gyro.consumer);
	p_uprobe_unregister_sync();
#else
	if (!p_uprobe_unregister || !g_gyro.inode)
		return -EOPNOTSUPP;
	inode = g_gyro.inode;
	p_uprobe_unregister(inode, g_gyro.convert_offset, &g_gyro.consumer);
#endif

	spin_lock_irqsave(&g_gyro.lock, flags);
	g_gyro.registered = false;
	spin_unlock_irqrestore(&g_gyro.lock, flags);

	ks_gyro_clear_state_locked();
	pr_info("uprobe unregistered\n");
	return 0;
}

static int gyro_setup(int convert_offset, int sensor_api)
{
	struct pid *old_owner;
	struct pid *new_owner;
	unsigned long flags;
	int result;
	bool same;

	if (convert_offset <= 0)
		return -EINVAL;
	if (sensor_api != KS_GYRO_API_AIDL && sensor_api != KS_GYRO_API_HIDL)
		return -EINVAL;

	mutex_lock(&g_gyro_lifecycle_lock);
	result = ks_gyro_resolve_symbols();
	if (result)
		goto out;

	if (g_gyro.registered) {
		same = g_gyro.sensor_api == sensor_api &&
		       g_gyro.convert_offset == convert_offset;

		if (!ks_gyro_owner_is_current_locked() &&
		    ks_gyro_owner_alive_locked()) {
			result = -EBUSY;
			goto out;
		}

		if (same) {
			if (!ks_gyro_owner_is_current_locked()) {
				new_owner = get_pid(task_tgid(current));
				if (!new_owner) {
					result = -ESRCH;
					goto out;
				}
				spin_lock_irqsave(&g_gyro.lock, flags);
				old_owner = g_gyro.owner_pid;
				g_gyro.owner_pid = new_owner;
				g_gyro.motion_enabled = false;
				g_gyro.mot_fx_bits = 0;
				g_gyro.mot_fy_bits = 0;
				spin_unlock_irqrestore(&g_gyro.lock, flags);
				if (old_owner)
					put_pid(old_owner);
			}
			result = 0;
			goto out;
		}

		ks_gyro_stop_motion_locked();
		result = ks_gyro_unregister_uprobe_locked();
		if (result)
			goto out;
	}

	result = ks_gyro_register_uprobe_locked(convert_offset, sensor_api);
out:
	mutex_unlock(&g_gyro_lifecycle_lock);
	return result;
}

static int gyro_motion(u32 x_bits, u32 y_bits, bool enabled)
{
	unsigned long flags;
	int result = 0;

	mutex_lock(&g_gyro_lifecycle_lock);
	if (!g_gyro.registered) {
		result = -ENODEV;
		goto out;
	}
	if (!ks_gyro_owner_is_current_locked()) {
		result = -EBUSY;
		goto out;
	}

	spin_lock_irqsave(&g_gyro.lock, flags);
	g_gyro.mot_fx_bits = x_bits;
	g_gyro.mot_fy_bits = y_bits;
	g_gyro.motion_enabled = enabled;
	spin_unlock_irqrestore(&g_gyro.lock, flags);
out:
	mutex_unlock(&g_gyro_lifecycle_lock);
	return result;
}

static int gyro_disable(void)
{
	int result = 0;

	mutex_lock(&g_gyro_lifecycle_lock);
	if (g_gyro.registered && !ks_gyro_owner_is_current_locked()) {
		result = -EBUSY;
		goto out;
	}
	ks_gyro_stop_motion_locked();
out:
	mutex_unlock(&g_gyro_lifecycle_lock);
	return result;
}

static int gyro_cleanup(void)
{
	int result = 0;

	mutex_lock(&g_gyro_lifecycle_lock);
	if (g_gyro.registered && !ks_gyro_owner_is_current_locked() &&
	    ks_gyro_owner_alive_locked()) {
		result = -EBUSY;
		goto out;
	}

	ks_gyro_stop_motion_locked();
	result = ks_gyro_unregister_uprobe_locked();
	if (!result && !g_gyro.registered && g_gyro.owner_pid)
		ks_gyro_clear_state_locked();
out:
	mutex_unlock(&g_gyro_lifecycle_lock);
	return result;
}

long ks_gyro_setup(void __user *arg)
{
	struct ks_gyro_setup_req req;

	if (!arg)
		return -EINVAL;
	if (copy_from_user(&req, arg, sizeof(req)))
		return -EFAULT;
	if (req.version != KS_GYRO_ABI_VERSION)
		return -EINVAL;

	req.result = gyro_setup(req.convert_offset, req.sensor_api);
	if (copy_to_user(arg, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}

long ks_gyro_motion(void __user *arg)
{
	struct ks_gyro_motion_req req;
	u32 xb, yb;

	if (!arg)
		return -EINVAL;
	if (copy_from_user(&req, arg, sizeof(req)))
		return -EFAULT;

	memcpy(&xb, &req.x, sizeof(xb));
	memcpy(&yb, &req.y, sizeof(yb));
	req.result = gyro_motion(xb, yb, req.enabled != 0);
	if (copy_to_user(arg, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}

long ks_gyro_get(void __user *arg)
{
	struct ks_gyro_state st;
	unsigned long flags;

	if (!arg)
		return -EINVAL;

	memset(&st, 0, sizeof(st));
	spin_lock_irqsave(&g_gyro.lock, flags);
	st.registered = (u8)g_gyro.registered;
	st.motion_enabled = (u8)g_gyro.motion_enabled;
	st.sensor_api = (u16)g_gyro.sensor_api;
	st.convert_offset = (u32)g_gyro.convert_offset;
	st.raw_x_bits = g_gyro.raw_x_bits;
	st.raw_y_bits = g_gyro.raw_y_bits;
	st.captured_events = g_gyro.captured;
	spin_unlock_irqrestore(&g_gyro.lock, flags);
	st.result = 0;

	if (copy_to_user(arg, &st, sizeof(st)))
		return -EFAULT;
	return 0;
}

long ks_gyro_disable(void)
{
	return gyro_disable();
}

long ks_gyro_cleanup(void)
{
	return gyro_cleanup();
}

void ks_gyro_release(void)
{
	mutex_lock(&g_gyro_lifecycle_lock);
	if (!g_gyro.registered || !ks_gyro_owner_is_current_locked()) {
		mutex_unlock(&g_gyro_lifecycle_lock);
		return;
	}
	ks_gyro_stop_motion_locked();
	if (ks_gyro_unregister_uprobe_locked())
		pr_warn("release: unregister failed\n");
	mutex_unlock(&g_gyro_lifecycle_lock);
}

int ks_gyro_init(void)
{
	spin_lock_init(&g_gyro.lock);
	return 0;
}

void ks_gyro_exit(void)
{
	int result;

	mutex_lock(&g_gyro_lifecycle_lock);
	ks_gyro_stop_motion_locked();
	result = ks_gyro_unregister_uprobe_locked();
	if (result)
		pr_err("exit unregister failed: %d\n", result);
	else if (!g_gyro.registered && g_gyro.owner_pid)
		ks_gyro_clear_state_locked();
	mutex_unlock(&g_gyro_lifecycle_lock);
}
