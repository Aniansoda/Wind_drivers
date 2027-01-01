#ifndef _COMM_H_
#define _COMM_H_
#include <linux/types.h>
#include <linux/ioctl.h>
extern bool g_wind_unloading;
#define WIND_IOC_MAGIC 0x56u
#define WIND_IOCTL(nr) _IOWR(WIND_IOC_MAGIC, (nr), uint64_t)
long wind_dispatch_ioctl(unsigned int cmd, unsigned long arg);
enum OPERATIONS
{
	OP_BIND = WIND_IOCTL(0x01),
	OP_UNBIND = WIND_IOCTL(0x02),
	OP_SET_MODE = WIND_IOCTL(0x03),
	OP_READ_MEM = WIND_IOCTL(0x04),
	OP_WRITE_MEM = WIND_IOCTL(0x05),
	OP_READ_BATCH = WIND_IOCTL(0x06),
	OP_WRITE_BATCH = WIND_IOCTL(0x07),
	OP_MODULE_BASE = WIND_IOCTL(0x08),
	OP_STATS = WIND_IOCTL(0x09),
	OP_HIDE_FILE = WIND_IOCTL(0x0A),
	OP_HIDE_PROCESS = WIND_IOCTL(0x0B),
	OP_UNHIDE_ALL = WIND_IOCTL(0x0C),
	OP_KGSL_HIDE = WIND_IOCTL(0x0D),
	OP_KGSL_HOOK = WIND_IOCTL(0x0E),
	OP_MEM_ALLOC = WIND_IOCTL(0x0F),
	OP_MEM_FREE = WIND_IOCTL(0x10),
	OP_MODULE_HIDE = WIND_IOCTL(0x11),
	OP_MODULE_SHOW = WIND_IOCTL(0x12),
	OP_MODULE_STATE = WIND_IOCTL(0x13),
	OP_DIAG = WIND_IOCTL(0x14),
	OP_TOUCH = WIND_IOCTL(0x15),
	OP_TOUCH_STATUS = WIND_IOCTL(0x16),
	OP_VINPUT_ACTIVE = WIND_IOCTL(0x17),
	OP_GYRO_SETUP = WIND_IOCTL(0x18),
	OP_GYRO_MOTION = WIND_IOCTL(0x19),
	OP_GYRO_GET = WIND_IOCTL(0x1A),
	OP_GYRO_DISABLE = WIND_IOCTL(0x1B),
	OP_GYRO_SCK_START = WIND_IOCTL(0x1C),
	OP_GYRO_SCK_STOP = WIND_IOCTL(0x1D),
	OP_GYRO_SCK_CFG = WIND_IOCTL(0x1E),
	OP_GYRO_SCK_STAT = WIND_IOCTL(0x1F),
	OP_UDP_INIT = WIND_IOCTL(0x20),
	OP_UDP_READ = WIND_IOCTL(0x21),
	OP_UDP_STOP = WIND_IOCTL(0x22),
	OP_UXN = WIND_IOCTL(0x23),
	OP_IPIBP = WIND_IOCTL(0x24),
	OP_PT_ADD = WIND_IOCTL(0x25),
	OP_PT_DEL = WIND_IOCTL(0x26),
	OP_PT_CLEAR = WIND_IOCTL(0x27),
	OP_PT_QUERY = WIND_IOCTL(0x28),
	OP_IPI_SESSION = WIND_IOCTL(0x29),
	OP_IPI_START = WIND_IOCTL(0x2A),
	OP_IPI_STOP = WIND_IOCTL(0x2B),
	OP_IPI_STATS = WIND_IOCTL(0x2C),
	OP_IPI_READ = WIND_IOCTL(0x2D),
	OP_IPI_WRITE = WIND_IOCTL(0x2E)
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
typedef struct _WIND_NL_MSG
{
	uint32_t magic;
	uint32_t op;
	uint64_t arg;
	int64_t  result;
} WIND_NL_MSG, *PWIND_NL_MSG;
typedef struct _SHAREMEM_REQUEST
{
	int32_t  pid;
	uint32_t protection;
	uint64_t size;
	uint64_t target_address;
	uint64_t caller_address;
	uint64_t allocated_size;
} SHAREMEM_REQUEST, *PSHAREMEM_REQUEST;

 
extern char g_wind_diag_sm[192];
#define WIND_DIAG_MAX 1024

typedef struct _PT_REQUEST
{
	int32_t  tgid;
	uint32_t kind;    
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
