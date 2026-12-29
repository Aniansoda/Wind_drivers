#ifndef _RESOLVE_H_
#define _RESOLVE_H_

/*
 * 符号/模块解析（移植自 lsnbm/Linux-android-arm64 的 export_fun）
 *
 * 与旧实现相比的区别：
 *   - 统一入口：kallsyms → 一次性 kprobe → 内核导出符号表，逐级回退
 *   - 额外提供按名字查模块（module base / size），不依赖已卸载的 sysfs
 *   - 提供 task/mm 的安全获取与引用计数封装
 */

#include <linux/types.h>
#include <linux/sched.h>
#include <linux/mm_types.h>

unsigned long wind_resolve_sym(const char *name);
unsigned long wind_kallsyms_file_lookup(const char *name);
unsigned long wind_resolve_sym_each(const char *const *names, int n);

/* 按模块名查基址与大小，成功返回 0 */
int wind_module_base_by_name(const char *name, unsigned long *base,
			     unsigned long *size);

/* 安全取 mm（自带引用计数），失败返回 NULL */
struct mm_struct *wind_get_mm_by_tgid(pid_t tgid, struct task_struct **task_out);
void wind_put_task(struct task_struct *t);

#endif
