#ifndef _COMM_H_
#define _COMM_H_

#include <linux/types.h>

extern bool g_wind_unloading;

#define WIND_OP_BASE 0x574E0000

enum OPERATIONS
{
	OP_BIND         = WIND_OP_BASE + 0x01,
	OP_UNBIND       = WIND_OP_BASE + 0x02,
	OP_READ_MEM     = WIND_OP_BASE + 0x03,
	OP_WRITE_MEM    = WIND_OP_BASE + 0x04,
	OP_READ_BATCH   = WIND_OP_BASE + 0x05,
	OP_WRITE_BATCH  = WIND_OP_BASE + 0x06,
	OP_SET_MODE     = WIND_OP_BASE + 0x07,
	OP_MODULE_BASE  = WIND_OP_BASE + 0x08,
	OP_HIDE_FILE    = WIND_OP_BASE + 0x09,
	OP_HIDE_PROCESS = WIND_OP_BASE + 0x0A,
	OP_UNHIDE_ALL   = WIND_OP_BASE + 0x0B,
	OP_KGSL_HIDE    = WIND_OP_BASE + 0x0E,
	OP_KGSL_HOOK    = WIND_OP_BASE + 0x0F,
	OP_GYRO_INSTALL = WIND_OP_BASE + 0x10,
	OP_GYRO_REMOVE  = WIND_OP_BASE + 0x11,
	OP_GYRO_SET     = WIND_OP_BASE + 0x12,
	OP_GYRO_ENABLE  = WIND_OP_BASE + 0x13,

	OP_WRPBP_SET          = WIND_OP_BASE + 0x26,
	OP_WRPBP_REMOVE       = WIND_OP_BASE + 0x27,
	OP_WRPBP_GET_CONFIG   = WIND_OP_BASE + 0x28,
	OP_WRPBP_GET_RECORDS  = WIND_OP_BASE + 0x29,
	OP_WRPBP_SET_VEC      = WIND_OP_BASE + 0x2A,
	OP_WRPBP_CLEAR_RECORDS= WIND_OP_BASE + 0x2B,
	OP_WRPBP_SET_FREGS    = WIND_OP_BASE + 0x56,

	OP_GYRO_STOP         = WIND_OP_BASE + 0x2C,
	OP_GYRO_RESUME       = WIND_OP_BASE + 0x2D,

	OP_STATS              = WIND_OP_BASE + 0x33,

	OP_CLONEBP_SET          = WIND_OP_BASE + 0x40,
	OP_CLONEBP_REMOVE       = WIND_OP_BASE + 0x41,
	OP_CLONEBP_GET_CONFIG   = WIND_OP_BASE + 0x42,
	OP_CLONEBP_GET_RECORDS  = WIND_OP_BASE + 0x43,
	OP_CLONEBP_SET_RECORD   = WIND_OP_BASE + 0x44,
	OP_CLONEBP_CLEAR_RECORDS= WIND_OP_BASE + 0x45,
	OP_CLONEBP_REFRESH      = WIND_OP_BASE + 0x46,
	OP_CLONEBP_TIMING       = WIND_OP_BASE + 0x47,
	OP_ACE_SET              = WIND_OP_BASE + 0x50,
	OP_ACE_QUERY            = WIND_OP_BASE + 0x51,

	OP_PAGE_HOOK            = WIND_OP_BASE + 0x57,
	OP_HOOK_VIEW            = WIND_OP_BASE + 0x58,
	OP_PAGEHOOK_STAT        = WIND_OP_BASE + 0x59,

	OP_MEM_ALLOC            = WIND_OP_BASE + 0x5A,
	OP_MEM_FREE             = WIND_OP_BASE + 0x5B,

	/* 内核级触摸注入 (移植自 OX) */
	OP_TOUCH_BIND           = WIND_OP_BASE + 0x5C,
	OP_TOUCH_INJECT         = WIND_OP_BASE + 0x5D,
	OP_TOUCH_UNBIND         = WIND_OP_BASE + 0x5E,

	/* 模块自隐藏: 摘 module 链表 + 摘 sysfs */
	OP_MODULE_HIDE          = WIND_OP_BASE + 0x60,
	OP_MODULE_SHOW          = WIND_OP_BASE + 0x61,
	OP_MODULE_STATE         = WIND_OP_BASE + 0x62,

	/* 诊断 (不依赖 sysfs; 模块自隐藏后 sysfs 已不可用) */
	OP_DIAG                 = WIND_OP_BASE + 0x63,
	OP_PARAS_STATE          = WIND_OP_BASE + 0x64,

	/* WRP 回写模式: arg=0 正常回写, arg=1 只观察(命中照记, 不回写) */
	OP_WRPBP_SET_OB         = WIND_OP_BASE + 0x65,
};

enum READ_MODE
{
	MODE_FAST = 0,
	MODE_SAFE = 1,
};

typedef struct _COPY_MEMORY
{
	pid_t pid;
	uintptr_t addr;
	void *buffer;
	size_t size;
} COPY_MEMORY, *PCOPY_MEMORY;

typedef struct _MODULE_BASE
{
	pid_t pid;
	char *name;
	uintptr_t base;
} MODULE_BASE, *PMODULE_BASE;

typedef struct _BATCH_ITEM
{
	uintptr_t addr;
	size_t size;
	void *buffer;
} BATCH_ITEM, *PBATCH_ITEM;

typedef struct _BATCH_REQUEST
{
	uint32_t count;
	uint32_t reserved;
	BATCH_ITEM items[];
} BATCH_REQUEST, *PBATCH_REQUEST;

typedef struct _MODE_REQUEST
{
	uint32_t mode;
} MODE_REQUEST, *PMODE_REQUEST;

typedef struct _GYRO_REQUEST
{
	u32 rx, ry, rz;
} GYRO_REQUEST, *PGYRO_REQUEST;

#define MMAP_PID_SHIFT   32
#define MMAP_OFF_MASK    0xFFFFFFFFULL

#define WIND_NL_MAGIC 0x574E4C31u

typedef struct _WIND_NL_MSG
{
	uint32_t magic;
	uint32_t op;
	uint64_t arg;
	int64_t  result;
} WIND_NL_MSG, *PWIND_NL_MSG;

#define CLONEBP_MAX_POINTS   32
#define CLONEBP_RECORD_MAX   256

typedef struct _CLONEBP_TIMING_CONFIG
{
	uint32_t mode;
	uint32_t target_ns;
	uint32_t jitter_ns;
	uint32_t bailout_max;
	uint64_t cost_ns;
	uint64_t pad_ns;
	uint64_t evt_cnt;
	uint32_t reserved[2];
} CLONEBP_TIMING_CONFIG, *PCLONEBP_TIMING_CONFIG;

#define CLONEBP_MAX_PAGES    64
#define CLONEBP_PATCH_MAX    16
#define CLONEBP_REG_MAX      8
#define CLONEBP_FREG_MAX     8
#define CLONEBP_BRK_IMM_BASE 0x1000

#define FREG_WIDTH_S  0
#define FREG_WIDTH_D  1
#define FREG_WIDTH_Q  2

#define CLONEBP_MODE_LOG     0
#define CLONEBP_MODE_REWRITE 1

#define CLONEBP_F_ONESHOT    0x1
#define CLONEBP_F_KEEP_ORIG  0x2
#define CLONEBP_F_NO_FLUSH   0x4

enum CLONEBP_STAT_IDX
{
	CLONEBP_ST_IFAULT_IN = 0,
	CLONEBP_ST_DFAULT_IN = 1,
	CLONEBP_ST_BRK_HIT   = 2,
	CLONEBP_ST_TLB_FLUSH = 3,
	CLONEBP_ST_CLONE_OK  = 4,
	CLONEBP_ST_CLONE_FAIL= 5,
	CLONEBP_ST_MAX       = 6,
};

typedef struct _CLONEBP_POINT_CONFIG
{
	uint64_t addr;
	uint32_t mode;
	uint32_t reg_base;
	uint32_t reg_mask;
	uint32_t flags;
	uint64_t reg_val[CLONEBP_REG_MAX];
	uint32_t imm;
	uint32_t patch_len;
	uint8_t  patch[CLONEBP_PATCH_MAX];

	uint32_t freg_base;
	uint32_t freg_mask;
	uint32_t freg_val[CLONEBP_FREG_MAX];

	uint32_t freg_width;
	uint64_t freg_val64[CLONEBP_FREG_MAX];
	uint64_t freg_val64_hi[CLONEBP_FREG_MAX];
	uint32_t fpcr_mask;
	uint32_t fpcr_val;

	uint64_t tpidrro_val;
	uint64_t tpidrro_mask;
} CLONEBP_POINT_CONFIG, *PCLONEBP_POINT_CONFIG;

typedef struct _CLONEBP_SET_REQUEST
{
	uint32_t pid;
	uint32_t point_count;
	CLONEBP_POINT_CONFIG points[];
} CLONEBP_SET_REQUEST, *PCLONEBP_SET_REQUEST;

typedef struct _CLONEBP_RECORD
{
	uint64_t trigger_pc;
	uint64_t hit_addr;
	uint32_t hits;
	uint32_t reserved;
} CLONEBP_RECORD, *PCLONEBP_RECORD;

typedef struct _CLONEBP_SET_RECORD_REQUEST
{
	uint32_t pid;
	uint32_t point_index;
	CLONEBP_POINT_CONFIG point;
} CLONEBP_SET_RECORD_REQUEST, *PCLONEBP_SET_RECORD_REQUEST;

typedef struct _CLONEBP_CONFIG
{
	uint32_t active_count;
	uint32_t shadow_pages;
	uint64_t faults_in_i;
	uint64_t faults_in_d;
	uint64_t brk_hits;
	uint64_t tlb_flushes;
	uint64_t clone_ok;
	uint64_t clone_fail;
	uint32_t reserved[2];
} CLONEBP_CONFIG, *PCLONEBP_CONFIG;

typedef struct _CLONEBP_RECORDS_REQUEST
{
	uint32_t point_index;
	uint32_t start_index;
	uint32_t capacity;
	uint32_t reserved;
	CLONEBP_RECORD *records;
	uint32_t *count_out;
} CLONEBP_RECORDS_REQUEST, *PCLONEBP_RECORDS_REQUEST;

#define WRPBP_MAX_POINTS    2
#define WRPBP_RECORD_MAX    256
#define WRPBP_VEC_BYTES     12

#define HWBP_MASK_ALL       0x7U

enum BP_TYPE
{
	BP_TYPE_EXEC  = 1,
	BP_TYPE_READ  = 2,
	BP_TYPE_WRITE = 3,
	BP_TYPE_RW    = 4,
};

enum BP_LEN
{
	BP_LEN_1 = 1,
	BP_LEN_2 = 2,
	BP_LEN_4 = 4,
	BP_LEN_8 = 8,
};

typedef struct _HWBP_RECORD
{
	uint64_t trigger_pc;
	uint64_t hit_addr;
	uint32_t op_mask;
	uint32_t reserved;
} HWBP_RECORD, *PHWBP_RECORD;

typedef struct _WRPBP_POINT_CONFIG
{
	uint64_t watch_addr;
	uint32_t watch_len;
	uint32_t type;
	uint32_t components;
	uint32_t freg_base;
	uint32_t freg_mask;
} WRPBP_POINT_CONFIG, *PWRPBP_POINT_CONFIG;

typedef struct _WRPBP_SET_REQUEST
{
	uint32_t pid;
	uint32_t point_count;
	WRPBP_POINT_CONFIG points[];
} WRPBP_SET_REQUEST, *PWRPBP_SET_REQUEST;

typedef struct _WRPBP_VEC_REQUEST
{
	int32_t  point_index;
	uint32_t enable;
	uint32_t x, y, z;
	uint32_t mask;
} WRPBP_VEC_REQUEST, *PWRPBP_VEC_REQUEST;

typedef struct _WRPBP_FREGS_REQUEST
{
	int32_t  point_index;
	uint32_t freg_base;
	uint32_t freg_mask;
	uint32_t freg_width;
	uint32_t freg_val[CLONEBP_FREG_MAX];
	uint64_t freg_val64[CLONEBP_FREG_MAX];
	uint64_t freg_val64_hi[CLONEBP_FREG_MAX];
	uint32_t fpcr_mask;
	uint32_t fpcr_val;
	uint64_t tpidrro_val;
	uint64_t tpidrro_mask;
} WRPBP_FREGS_REQUEST, *PWRPBP_FREGS_REQUEST;

typedef struct _WRPBP_CONFIG
{
	uint32_t active_count;
	uint32_t watch_addr_lo;
	uint32_t watch_addr_hi;
	uint32_t skipped;
	uint32_t writes;
	uint32_t fails;
	uint32_t reserved;
	uint32_t reserved2;
} WRPBP_CONFIG, *PWRPBP_CONFIG;

typedef struct _WRPBP_RECORDS_REQUEST
{
	uint32_t point_index;
	uint32_t start_index;
	uint32_t capacity;
	uint32_t reserved;
	HWBP_RECORD *records;
	uint32_t *count_out;
} WRPBP_RECORDS_REQUEST, *PWRPBP_RECORDS_REQUEST;

#define ACE_F_MAPS     (1u << 0)
#define ACE_F_MODS     (1u << 1)
#define ACE_F_KSYM     (1u << 2)
#define ACE_F_TRACERP  (1u << 3)
#define ACE_F_FS       (1u << 4)
#define ACE_F_COMM     (1u << 5)
#define ACE_F_PORT     (1u << 6)
#define ACE_F_PROP     (1u << 7)
#define ACE_F_FD       (1u << 8)
#define ACE_F_SMAPS    (1u << 9)
#define ACE_F_MASK     0x3FFu

typedef struct _ACE_STAT
{
	uint32_t tgid;
	uint32_t features;
	uint64_t maps_drop;
	uint64_t mod_drop;
	uint64_t ksym_drop;
	uint64_t tracerp_hide;
	uint64_t fs_drop;
	uint64_t comm_drop;
	uint64_t port_drop;
	uint64_t smaps_drop;
	uint64_t fd_drop;
	uint64_t prop_hit;
} ACE_STAT, *PACE_STAT;

typedef struct _ACE_SET_REQUEST
{
	uint32_t tgid;
	uint32_t features;
	uint32_t verbose;
	uint32_t inte;
} ACE_SET_REQUEST, *PACE_SET_REQUEST;

#define ACE_QUERY_STAT       1
#define ACE_QUERY_FEATURES   2
#define ACE_QUERY_PKGNAME    3

#define ACE_PKGNAME_MAX      256

#define PAGE_HOOK_REMOVE     0U
#define PAGE_HOOK_INSTALL    1U
#define PAGE_HOOK_PATCH_MAX  256U

typedef struct _PAGE_HOOK_REQUEST
{
	int32_t  pid;
	uint32_t action;
	uint64_t address;
	uint64_t patch_buffer;
	uint32_t patch_size;
	uint32_t flags;
} PAGE_HOOK_REQUEST, *PPAGE_HOOK_REQUEST;

#define PAGE_HOOK_VIEW_DATA  0U

typedef struct _HOOK_VIEW_REQUEST
{
	int32_t  pid;
	uint32_t view;
	uint64_t address;
} HOOK_VIEW_REQUEST, *PHOOK_VIEW_REQUEST;

typedef struct _ACE_QUERY_REQUEST
{
	uint32_t cmd;
	uint32_t pid;
	uint32_t reserved0;
	uint32_t reserved1;
	ACE_STAT stat;
	uint32_t features;
	char     pkgname[ACE_PKGNAME_MAX];
} ACE_QUERY_REQUEST, *PACE_QUERY_REQUEST;

#define PAGEHOOK_STAT_MAX_PAGES 16

typedef struct _PAGEHOOK_PAGE_INFO
{
	uint64_t va;
	uint32_t state;
	uint32_t pad;
	uint64_t ifault;
	uint64_t dfault;
} PAGEHOOK_PAGE_INFO;

typedef struct _PAGEHOOK_STAT
{
	uint32_t page_cnt;
	uint32_t page_cnt_used;
	uint64_t ifault;
	uint64_t dfault;
	uint64_t switch_cnt;
	uint64_t view_orig;
	PAGEHOOK_PAGE_INFO pages[PAGEHOOK_STAT_MAX_PAGES];
} PAGEHOOK_STAT, *PPAGEHOOK_STAT;

typedef struct _SHAREMEM_REQUEST
{
	int32_t  pid;
	uint32_t protection;
	uint64_t size;
	uint64_t target_address;
	uint64_t caller_address;
	uint64_t allocated_size;
} SHAREMEM_REQUEST, *PSHAREMEM_REQUEST;

__attribute__((weak)) char g_wind_diag_cb[192] = "clonebp: uninit";
__attribute__((weak)) char g_wind_diag_ph[192] = "pagehook: uninit";
__attribute__((weak)) char g_wind_diag_sm[192] = "sharemem: uninit";

/* ---- 触摸注入 (OP_TOUCH_*) ----
 * action: 0=抬起(up) 非0=按下(down)
 * x/y   : 屏幕绝对坐标, 单位与目标 input_dev 的 ABS_MT_POSITION_X/Y 一致
 */
typedef struct _TOUCH_BIND_REQ
{
	char name[64];   /* 触摸设备名前缀, 如 "synaptics" / "touch" */
} TOUCH_BIND_REQ, *PTOUCH_BIND_REQ;

typedef struct _TOUCH_INJECT_REQ
{
	uint8_t  action;
	uint8_t  pad[3];
	uint32_t x;
	uint32_t y;
} TOUCH_INJECT_REQ, *PTOUCH_INJECT_REQ;

/* ---- 诊断 (OP_DIAG / OP_PARAS_STATE) ---- */
#define WIND_DIAG_MAX 1024

typedef struct _PARAS_STATE
{
	int32_t  host;        /* 0=off 1=zygote 2=netd 3=both 4=uring 5=all */
	int32_t  hooks;       /* 实际挂上的 kretprobe 数量, 0 表示寄生不可用 */
	uint64_t reqs;
	uint64_t bad;
	char     host_name[24];
} PARAS_STATE, *PPARAS_STATE;

#endif
