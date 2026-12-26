#ifndef _COMM_H_
#define _COMM_H_
#include <linux/types.h>
extern bool g_wind_unloading;
#define WIND_OP_BASE 0x574E0000
#define WIND_HOOK_OPT 0x5744u
long wind_dispatch_ioctl(unsigned int cmd, unsigned long arg);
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
	OP_STATS              = WIND_OP_BASE + 0x33,
	OP_ACE_SET              = WIND_OP_BASE + 0x50,
	OP_ACE_QUERY            = WIND_OP_BASE + 0x51,
	OP_PAGE_HOOK            = WIND_OP_BASE + 0x57,
	OP_HOOK_VIEW            = WIND_OP_BASE + 0x58,
	OP_PAGEHOOK_STAT        = WIND_OP_BASE + 0x59,
	OP_MEM_ALLOC            = WIND_OP_BASE + 0x5A,
	OP_MEM_FREE             = WIND_OP_BASE + 0x5B,
	OP_MODULE_HIDE          = WIND_OP_BASE + 0x60,
	OP_MODULE_SHOW          = WIND_OP_BASE + 0x61,
	OP_MODULE_STATE         = WIND_OP_BASE + 0x62,
	OP_DIAG                 = WIND_OP_BASE + 0x63,
	OP_PARAS_STATE          = WIND_OP_BASE + 0x64,
	OP_TOUCH                = WIND_OP_BASE + 0x70,
	OP_TOUCH_STATUS         = WIND_OP_BASE + 0x71,
	OP_KSGYRO_SETUP         = WIND_OP_BASE + 0x73,
	OP_KSGYRO_MOTION        = WIND_OP_BASE + 0x74,
	OP_KSGYRO_GET           = WIND_OP_BASE + 0x75,
	OP_KSGYRO_DISABLE       = WIND_OP_BASE + 0x76,
	OP_UDP_INIT             = WIND_OP_BASE + 0x77,
	OP_UDP_READ             = WIND_OP_BASE + 0x78,
	OP_UDP_STOP             = WIND_OP_BASE + 0x79,
	OP_UXN                  = WIND_OP_BASE + 0x7A,
	OP_IPIBP                = WIND_OP_BASE + 0x80,
	/* 双页表断点（DPTDBG）：UXN/RO 影子页 + arm64 模拟器重放 */

	OP_PT_ADD               = WIND_OP_BASE + 0x90,
	OP_PT_DEL               = WIND_OP_BASE + 0x91,
	OP_PT_CLEAR             = WIND_OP_BASE + 0x92,
	OP_PT_QUERY             = WIND_OP_BASE + 0x93,
	/* ETMDBG（硬件追踪，TRBE）：不改页表也不改调试寄存器 */
	/* 影子页迁移 */
	OP_GHOST_RESERVE        = WIND_OP_BASE + 0xB0,
	OP_GHOST_WRITE          = WIND_OP_BASE + 0xB1,
	OP_GHOST_INFO           = WIND_OP_BASE + 0xB2,
	OP_GHOST_DESTROY        = WIND_OP_BASE + 0xB3,
	/* 虚拟触控输入 */
	OP_VINPUT_INIT          = WIND_OP_BASE + 0xB8,
	OP_VINPUT_EVENT         = WIND_OP_BASE + 0xB9,
	OP_VINPUT_ACTIVE        = WIND_OP_BASE + 0xBA,
	/* 陀螺仪侧信道对抗（socket sendmsg 改写） */
	/* IPI 层（按 paradise_api.h ABI 移植，0xC8..0xCD） */
	OP_IPI_SESSION           = WIND_OP_BASE + 0xC8,
	OP_IPI_START             = WIND_OP_BASE + 0xC9,
	OP_IPI_STOP              = WIND_OP_BASE + 0xCA,
	OP_IPI_STATS             = WIND_OP_BASE + 0xCB,
	OP_IPI_READ              = WIND_OP_BASE + 0xCC,
	OP_IPI_WRITE             = WIND_OP_BASE + 0xCD,

	OP_GYRO_SCK_START       = WIND_OP_BASE + 0xC0,
	OP_GYRO_SCK_STOP        = WIND_OP_BASE + 0xC1,
	OP_GYRO_SCK_CFG         = WIND_OP_BASE + 0xC2,
	OP_GYRO_SCK_STAT        = WIND_OP_BASE + 0xC3,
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
#define FREG_WIDTH_S  0
#define FREG_WIDTH_D  1
#define FREG_WIDTH_Q  2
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
/*
 * 这三个诊断缓冲不要在头文件里给 weak 定义。
 * weak 符号是可被抢占的，clang 会按 GOT 相对方式访问，
 * 生成 R_AARCH64_ADR_GOT_PAGE(311) / LD64_GOT_LO12_NC(312)，
 * 而模块加载器不支持 GOT 重定位：
 *   module wind: unsupported RELA relocation: 311
 * 改为普通 extern 声明，定义放 comm.c（每个符号只出现一次）。
 */
extern char g_wind_diag_cb[192];
extern char g_wind_diag_ph[192];
extern char g_wind_diag_sm[192];
#define WIND_DIAG_MAX 1024
typedef struct _PARAS_STATE
{
	int32_t  host;
	int32_t  hooks;
	uint64_t reqs;
	uint64_t bad;
	char     host_name[24];
} PARAS_STATE, *PPARAS_STATE;

typedef struct _PT_REQUEST
{
	int32_t  tgid;
	uint32_t kind;   /* 1=读 2=写 4=执行 */
	uint64_t va;
	uint64_t len;
} PT_REQUEST, *PPT_REQUEST;

typedef struct _PT_STAT
{
	int32_t  used;
	int32_t  tgid;
	uint64_t va;
	uint64_t len;
	uint32_t kind;
	uint32_t pad;
	uint64_t hits;
	uint64_t last_pc;
	uint64_t last_x0;
} PT_STAT, *PPT_STAT;




/* 影子页迁移请求/状态 */
typedef struct _GHOST_REQUEST
{
	int32_t  tgid;
	uint32_t pad;
	uint64_t size;
	uint64_t near;
	uint64_t base;
	uint64_t buf;
} GHOST_REQUEST, *PGHOST_REQUEST;

typedef struct _GHOST_INFO
{
	int32_t  active;
	int32_t  tgid;
	uint64_t base;
	uint64_t size;
	uint64_t written;
	int32_t  status;
	int32_t  pad;
} GHOST_INFO, *PGHOST_INFO;

/* 虚拟触控请求 */
typedef struct _VINPUT_REQUEST
{
	int32_t  slots;
	int32_t  slot;
	int32_t  x;
	int32_t  y;
	int32_t  touching;
	int32_t  pad;
} VINPUT_REQUEST, *PVINPUT_REQUEST;


typedef struct _GYRO_SCK_CFG
{
	int32_t  enable;
	int32_t  silence;
	int32_t  sx, sy, sz;
	int32_t  ox, oy, oz;
	uint32_t tgid;
} GYRO_SCK_CFG, *PGYRO_SCK_CFG;

typedef struct _GYRO_SCK_STAT
{
	int32_t  on;
	uint32_t tgid;
	uint64_t calls;
	uint64_t events;
	uint64_t rewritten;
	int32_t  last_err;
	int32_t  pad;
} GYRO_SCK_STAT, *PGYRO_SCK_STAT;

#endif
