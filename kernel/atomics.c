#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/types.h>

/*
 * 强制 -march=...+lse 后，clang 在少数位置仍会生成 __atomic_load_N /
 * __atomic_store_N 调用（libatomic 的入口），而内核没有导出这些符号，
 * 导致 insmod 报 Unknown symbol __atomic_load_4 / __atomic_store_4。
 *
 * 这里在模块内提供 1/2/4/8 字节实现，语义与 libatomic 一致：
 * 顺序一致性、自然对齐。只在我们自己的模块里生效，不覆盖内核。
 */

#define WIND_ATOMIC_DECL(sz, type)					\
	type __atomic_load_##sz(const type *ptr, int memorder);		\
	void __atomic_store_##sz(type *ptr, type val, int memorder);

WIND_ATOMIC_DECL(1, u8)
WIND_ATOMIC_DECL(2, u16)
WIND_ATOMIC_DECL(4, u32)
WIND_ATOMIC_DECL(8, u64)

#define WIND_ATOMIC_IMPL(sz, type)					\
	type __atomic_load_##sz(const type *ptr, int memorder)		\
	{								\
		type v;							\
		(void)memorder;						\
		__asm__ __volatile__("dmb ish" ::: "memory");		\
		v = *(const volatile type *)ptr;			\
		__asm__ __volatile__("dmb ish" ::: "memory");		\
		return v;						\
	}								\
	void __atomic_store_##sz(type *ptr, type val, int memorder)	\
	{								\
		(void)memorder;						\
		__asm__ __volatile__("dmb ish" ::: "memory");		\
		*(volatile type *)ptr = val;				\
		__asm__ __volatile__("dmb ish" ::: "memory");		\
	}

WIND_ATOMIC_IMPL(1, u8)
WIND_ATOMIC_IMPL(2, u16)
WIND_ATOMIC_IMPL(4, u32)
WIND_ATOMIC_IMPL(8, u64)
