#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/types.h>

 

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
