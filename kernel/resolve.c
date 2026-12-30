#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/rcupdate.h>
#include <linux/mm.h>
#include <linux/version.h>

#include <linux/kprobes.h>
#include <linux/string.h>

#include "resolve.h"
#include "sym.h"

 

unsigned long wind_resolve_sym(const char *name)
{
	unsigned long a;
	struct kprobe kp;

	if (!name || !name[0])
		return 0;

	a = wind_kallsyms_lookup_name(name);
	if (a)
		return a;

	memset(&kp, 0, sizeof(kp));
	kp.symbol_name = name;
	if (register_kprobe(&kp) == 0) {
		a = (unsigned long)kp.addr;
		unregister_kprobe(&kp);
		if (a)
			return a;
	}
	return 0;
}

unsigned long wind_resolve_sym_each(const char *const *names, int n)
{
	int i;

	for (i = 0; i < n; i++) {
		unsigned long a = wind_resolve_sym(names[i]);

		if (a)
			return a;
	}
	return 0;
}

typedef struct module *(*wind_find_module_fn)(const char *);
static noinline __attribute__((no_sanitize("cfi"))) struct module *wind_call_find_module(wind_find_module_fn fn, const char *name)
{
	return fn(name);
}

int wind_module_base_by_name(const char *name, unsigned long *base,
			     unsigned long *size)
{
	

 
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	(void)name; (void)base; (void)size;
	return -EOPNOTSUPP;
#else
	static wind_find_module_fn fn;
	struct module *m;

	if (!name)
		return -EINVAL;
	if (!fn) {
		long v = wind_resolve_sym("find_module");

		if (!v)
			return -EOPNOTSUPP;
		fn = (wind_find_module_fn)v;
	}
	m = wind_call_find_module(fn, name);
	if (!m)
		return -ENOENT;
	if (base)
		*base = (unsigned long)m->core_layout.base;
	if (size)
		*size = (unsigned long)m->core_layout.size;
	return 0;
#endif
}

struct mm_struct *wind_get_mm_by_tgid(pid_t tgid, struct task_struct **task_out)
{
	struct task_struct *t;
	struct mm_struct *mm;

	rcu_read_lock();
	t = find_task_by_vpid(tgid);
	if (t)
		get_task_struct(t);
	rcu_read_unlock();

	if (!t)
		return NULL;

	mm = get_task_mm(t);
	if (task_out)
		*task_out = t;
	else
		put_task_struct(t);
	return mm;
}

void wind_put_task(struct task_struct *t)
{
	if (t)
		put_task_struct(t);
}

 

 

 
unsigned long wind_kallsyms_file_lookup(const char *name)
{
	(void)name;
	return 0;
}

 
#if defined(MODULE_IMPORT_NS) && defined(WIND_USE_VFS_LOOKUP)

 
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
MODULE_IMPORT_NS("ANDROID_GKI_VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#else
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
MODULE_IMPORT_NS(ANDROID_GKI_VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
#endif
#endif
