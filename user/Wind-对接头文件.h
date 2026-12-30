#ifndef WIND_DRIVER_USER_H
#define WIND_DRIVER_USER_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <atomic>
#include <thread>
#include <poll.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <netinet/in.h>
#include <sys/syscall.h>

#pragma pack(push, 1)
struct wind_ipi_regs {          
	uint64_t x[31];         
	uint64_t sp;            
	uint64_t pc;            
	uint64_t pstate;        
	uint32_t valid;         
	uint32_t is_user;       
};

struct wind_ipi_fp_regs {
	struct wind_ipi_regs gp;
	uint8_t  q_pad[8];
	uint8_t  q[32][16];
	uint32_t fpsr;
	uint32_t fpcr;
	uint64_t timestamp_ns;
	uint32_t valid;
	uint32_t fp_source;     
};

struct wind_ipi_stats {
	uint64_t attempts, valid, not_running, invalid, send_errors;
	uint64_t coalesced, overwritten;
	uint32_t tid, running, capacity, buffered;
};

struct wind_ipi_req {
	uint32_t tid;
	uint32_t capacity;
};
#pragma pack(pop)

#define WIND_IOC_MAGIC 0x56u
#define WIND_IOCTL(nr) _IOWR(WIND_IOC_MAGIC, (nr), uint64_t)
#define IPIBP_MAX_POINTS     16
#define IPIBP_ACT_SET        0
#define IPIBP_ACT_ENABLE     1
#define IPIBP_ACT_DISABLE    2
#define IPIBP_ACT_CLEAR      3
#define IPIBP_ACT_QUERY      4
#define IPIBP_BCR_E          (1u << 0)
#define IPIBP_BCR_PMC        (0x2u << 1)
#define IPIBP_BCR_BAS_MATCH  (0x3u << 5)

struct ipibp_req {
	uint32_t action;
	uint32_t slot;
	uint64_t addr;
	uint32_t ctl;
	uint32_t rsv;
} __attribute__((packed));

struct ipibp_stat {
	uint32_t cnt;
	uint32_t online;
	uint64_t hits[IPIBP_MAX_POINTS];
	uint64_t pc[IPIBP_MAX_POINTS];
	uint32_t enable[IPIBP_MAX_POINTS];
	uint32_t rsv;
};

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

struct touch_event_req {
	int32_t  slot;
	int32_t  x;
	int32_t  y;
	int32_t  down;
};

#define TOUCH_STATUS_PATH_MAX 96
#define TOUCH_STATUS_COMM_MAX 16

struct touch_status {
	uint8_t  installed;
	uint8_t  last_reject_reason;
	uint16_t pad0;
	uint32_t patched_uid;
	uint64_t reject_uid_count;
	uint64_t reject_name_count;
	uint64_t reject_path_count;
	uint64_t reject_caps_count;
	char     patched_path[TOUCH_STATUS_PATH_MAX];
	char     patched_comm[TOUCH_STATUS_COMM_MAX];
	int32_t  abs_x_min;
	int32_t  abs_x_max;
	int32_t  abs_y_min;
	int32_t  abs_y_max;
	uint8_t  has_mt_slot;
	uint8_t  has_mt_tracking_id;
	uint8_t  has_btn_touch;
	uint8_t  pad1[5];
};

#define GYRO_ABI_VERSION      1
#define GYRO_SENSOR_TYPE_GYRO 4
#define GYRO_API_AIDL         0
#define GYRO_API_HIDL         1

struct gyro_setup_req {
	uint32_t version;
	uint32_t convert_offset;
	uint32_t sensor_api;
	uint32_t result;
};

struct gyro_motion_req {
	uint32_t x;
	uint32_t y;
	uint32_t enabled;
	uint32_t result;
};

struct gyro_state {
	uint32_t installed;
	uint32_t enabled;
	int32_t  sensor_type;
	uint32_t convert_offset;
	uint32_t sensor_api;
	uint32_t injects;
	uint32_t result;
	uint32_t reserved;
};

typedef struct _GYRO_SCK_CFG
{
	int32_t enable;
	int32_t silence;
	int32_t sx, sy, sz;
	int32_t ox, oy, oz;
	uint32_t tgid;
} GYRO_SCK_CFG;

typedef struct _GYRO_SCK_STAT
{
	int32_t on;
	uint32_t tgid;
	uint64_t calls;
	uint64_t events;
	uint64_t rewritten;
	int32_t last_err;
	int32_t pad;
} GYRO_SCK_STAT;

#define UDP_CAP_MAX_PAYLOAD 2048
#define UDP_CAP_READ_MAX    32
#define UDP_CAP_RING        256
#define UDP_CAP_F_TRUNC     0x1

struct udp_cap_packet {
	uint32_t src_ip;
	uint32_t dst_ip;
	uint16_t src_port;
	uint16_t dst_port;
	uint16_t payload_len;
	uint16_t flags;
	uint32_t sock_uid;
	uint64_t seq;
	uint64_t ts_ns;
	uint32_t reserved;
	uint8_t  payload[UDP_CAP_MAX_PAYLOAD];
};

struct udp_cap_init_req {
	int32_t  pid;
	uint32_t min_payload;
	uint32_t max_payload;
	uint32_t max_count;
	uint32_t captured;
	uint32_t overflow;
	uint32_t reserved;
};

struct udp_cap_read_req {
	uint32_t max_count;
	uint32_t out_count;
	uint64_t buf;
	uint64_t captured;
	uint64_t overflow;
	uint32_t reserved;
};

#define UXN_BIT  (1ULL << 54)
#define UXN_MARK (1ULL << 58)
#define UXN_ACTION_QUERY  0
#define UXN_ACTION_ARM    1
#define UXN_ACTION_DISARM 2
#define UXN_MAX_PAGES     16

struct uxn_request {
	int32_t  pid;
	uint32_t action;
	uint64_t addr;
	uint64_t orig_pte;
	uint32_t state;
	uint32_t reserved;
};

typedef struct _WIND_MAP_STATS
{
	uint64_t reads;
	uint64_t hits;
	uint64_t misses;
	uint64_t evicts;
	uint64_t cached;
	uint64_t tr_hits;
	uint64_t tr_misses;
} WIND_MAP_STATS, *PWIND_MAP_STATS;

#define FREG_WIDTH_S  0
#define FREG_WIDTH_D  1
#define FREG_WIDTH_Q  2

typedef struct _SHAREMEM_REQUEST
{
	int32_t  pid;
	uint32_t protection;
	uint64_t size;
	uint64_t target_address;
	uint64_t caller_address;
	uint64_t allocated_size;
} SHAREMEM_REQUEST;


#define WIND_DIAG_MAX 1024

static_assert(sizeof(SHAREMEM_REQUEST) == 40, "SHAREMEM_REQUEST 必须 40 字节");

static inline int wind_channel_open(void)
{
	int fd = -1;
	long r = syscall(142, 0x7a3b9c4du, 0x2f8e1d6bu, 0, &fd);
	(void)r;
	return fd >= 0 ? fd : -1;
}

class c_wind
{
public:

	explicit c_wind(int channel_fd = -1)
	{
		fd = (channel_fd >= 0) ? channel_fd : wind_channel_open();
		bound = false;
		pid = 0;
		pthread_mutex_init(&mtx, NULL);
	}

	bool try_hook() { return fd >= 0; }

	bool attach_fd(int channel_fd) { fd = channel_fd; return fd >= 0; }

	~c_wind()
	{
		snap_stop();
		if (bound)
			xfer_locked(OP_UNBIND, 0);
		if (fd >= 0)
			close(fd);
		pthread_mutex_destroy(&mtx);
	}

	bool ok() const { return fd >= 0; }

	int channel_fd() const { return fd; }

	bool is_bound() const { return bound; }

	pid_t target_pid() const { return pid; }

	int hook_state() const { return fd >= 0 ? 1 : 0; }
	bool initialize(pid_t target)
	{
		if (xfer_impl(OP_BIND, (uintptr_t)target) != 0)
		{
			printf("[ - ] bind pid %d 失败\n", target);
			return false;
		}
		pid = target;
		bound = true;
		return true;
	}

		int unbind()
	{
		int ret = (int)xfer_impl(OP_UNBIND, 0);

		bound = false;
		pid = 0;
		return ret;
	}

		static c_wind &instance(pid_t target = 0, int channel_fd = -1)
	{
		static c_wind inst(channel_fd);

		if (target > 0 && !inst.is_bound())
			inst.initialize(target);
		return inst;
	}

		long xfer_impl(unsigned int op, uintptr_t arg)
	{
		long ret;

		pthread_mutex_lock(&mtx);
		ret = xfer_locked(op, arg);
		if (ret < 0 && (errno == ESRCH || errno == ENOTCONN) &&
		    op != OP_BIND && op != OP_UNBIND && pid > 0) {
			if (xfer_locked(OP_BIND, (uintptr_t)pid) == 0)
				ret = xfer_locked(op, arg);
		}
		pthread_mutex_unlock(&mtx);
		return ret;
	}

		long xfer_locked(unsigned int op, uintptr_t arg)
	{
		if (fd < 0)
			return -ENODEV;
		return ioctl(fd, op, (unsigned long)arg);
	}

		template <typename T>
	long xfer(unsigned int op, T arg)
	{
		return xfer_impl(op, (uintptr_t)arg);
	}

		long call(unsigned op, uintptr_t arg) { return xfer_impl(op, arg); }

		int set_mode(int mode)
	{
		MODE_REQUEST mr;

		mr.mode = (uint32_t)mode;
		return (int)xfer_impl(OP_SET_MODE, (uintptr_t)&mr);
	}

		int set_fast() { return set_mode(MODE_FAST); }

		int set_safe() { return set_mode(MODE_SAFE); }

		int stats(WIND_MAP_STATS *out) { return out ? (int)xfer_impl(OP_STATS, (uintptr_t)out) : -1; }

		bool read(uintptr_t addr, void *buffer, size_t size)
	{
		COPY_MEMORY cm;

		cm.pid = pid;
		cm.addr = addr;
		cm.buffer = buffer;
		cm.size = size;
		return xfer_impl(OP_READ_MEM, (uintptr_t)&cm) == 0;
	}

		bool write(uintptr_t addr, const void *buffer, size_t size)
	{
		COPY_MEMORY cm;

		cm.pid = pid;
		cm.addr = addr;
		cm.buffer = (void *)buffer;
		cm.size = size;
		return xfer_impl(OP_WRITE_MEM, (uintptr_t)&cm) == 0;
	}

		template <typename T>
	T read(uintptr_t addr)
	{
		T res;

		memset(&res, 0, sizeof(T));
		read(addr, &res, sizeof(T));
		return res;
	}

		template <typename T>
	bool write(uintptr_t addr, T value)
	{
		return write(addr, &value, sizeof(T));
	}

		int read_batch(const uintptr_t *addrs, void **buffers, const size_t *sizes, uint32_t count)
	{
		BATCH_REQUEST *req;
		size_t total;
		int ret;

		if (count == 0 || count > 1024 || !addrs || !buffers || !sizes)
			return -1;
		total = sizeof(BATCH_REQUEST) + (size_t)count * sizeof(BATCH_ITEM);
		req = (BATCH_REQUEST *)malloc(total);
		if (!req)
			return -1;
		req->count = count;
		req->reserved = 0;
		for (uint32_t i = 0; i < count; i++)
		{
			req->items[i].addr = addrs[i];
			req->items[i].size = sizes[i];
			req->items[i].buffer = buffers[i];
		}
		ret = (int)xfer_impl(OP_READ_BATCH, (uintptr_t)req);
		free(req);
		return ret;
	}

		int write_batch(const uintptr_t *addrs, void **buffers, const size_t *sizes, uint32_t count)
	{
		BATCH_REQUEST *req;
		size_t total;
		int ret;

		if (count == 0 || count > 1024 || !addrs || !buffers || !sizes)
			return -1;
		total = sizeof(BATCH_REQUEST) + (size_t)count * sizeof(BATCH_ITEM);
		req = (BATCH_REQUEST *)malloc(total);
		if (!req)
			return -1;
		req->count = count;
		req->reserved = 0;
		for (uint32_t i = 0; i < count; i++)
		{
			req->items[i].addr = addrs[i];
			req->items[i].size = sizes[i];
			req->items[i].buffer = buffers[i];
		}
		ret = (int)xfer_impl(OP_WRITE_BATCH, (uintptr_t)req);
		free(req);
		return ret;
	}

		template <typename C>
	int read_batch(const C &items)
	{
		uint32_t n = (uint32_t)items.size();
		uintptr_t *a;
		void **b;
		size_t *s;
		int ret;

		if (n == 0 || n > 1024)
			return -1;
		a = (uintptr_t *)malloc(sizeof(uintptr_t) * n);
		b = (void **)malloc(sizeof(void *) * n);
		s = (size_t *)malloc(sizeof(size_t) * n);
		if (!a || !b || !s) {
			free(a); free(b); free(s);
			return -1;
		}
		for (uint32_t i = 0; i < n; ++i) {
			a[i] = items[i].addr;
			b[i] = items[i].buffer;
			s[i] = items[i].size;
		}
		ret = read_batch(a, b, s, n);
		free(a); free(b); free(s);
		return ret;
	}

		template <typename C>
	int write_batch(const C &items)
	{
		uint32_t n = (uint32_t)items.size();
		uintptr_t *a;
		void **b;
		size_t *s;
		int ret;

		if (n == 0 || n > 1024)
			return -1;
		a = (uintptr_t *)malloc(sizeof(uintptr_t) * n);
		b = (void **)malloc(sizeof(void *) * n);
		s = (size_t *)malloc(sizeof(size_t) * n);
		if (!a || !b || !s) {
			free(a); free(b); free(s);
			return -1;
		}
		for (uint32_t i = 0; i < n; ++i) {
			a[i] = items[i].addr;
			b[i] = items[i].buffer;
			s[i] = items[i].size;
		}
		ret = write_batch(a, b, s, n);
		free(a); free(b); free(s);
		return ret;
	}

		struct FieldRef
	{
		size_t off;
		size_t size;
		void *dst;
	};

		int read_fields(uintptr_t base, const FieldRef *fields, int count)
	{
		BATCH_REQUEST *req;
		size_t total;
		int ret;

		if (!fields || count <= 0)
			return -1;
		if (count > 256)
			count = 256;
		total = sizeof(BATCH_REQUEST) + (size_t)count * sizeof(BATCH_ITEM);
		req = (BATCH_REQUEST *)malloc(total);
		if (!req)
			return -1;
		req->count = (uint32_t)count;
		req->reserved = 0;
		for (int i = 0; i < count; i++)
		{
			req->items[i].addr = base + fields[i].off;
			req->items[i].size = fields[i].size;
			req->items[i].buffer = fields[i].dst;
		}
		ret = (int)xfer_impl(OP_READ_BATCH, (uintptr_t)req);
		free(req);
		return ret;
	}

		uintptr_t get_module_base(const char *name)
	{
		MODULE_BASE mb;
		char buf[0x100] = {0};

		if (!name)
			return 0;
		strncpy(buf, name, sizeof(buf) - 1);
		mb.pid = pid;
		mb.name = buf;
		mb.base = 0;
		if (xfer_impl(OP_MODULE_BASE, (uintptr_t)&mb) != 0)
			return 0;
		return mb.base;
	}

		uintptr_t base_plus(const char *name, uintptr_t off)
	{
		uintptr_t b = get_module_base(name);

		return b ? b + off : 0;
	}

		void *map(uintptr_t target_va, size_t length)
	{
		if (fd < 0)
			return MAP_FAILED;
		return mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
		            (off_t)(target_va & ~(uintptr_t)(getpagesize() - 1)));
	}

		static void unmap(void *p, size_t length)
	{
		if (p && p != MAP_FAILED)
			munmap(p, length);
	}

		void *map_target(uintptr_t va, size_t length)
	{
		uintptr_t page = va & ~(uintptr_t)(getpagesize() - 1);
		size_t span = length + (size_t)(va - page);
		void *p;

		if (fd < 0)
			return NULL;
		p = mmap(NULL, span, PROT_READ, MAP_SHARED, fd, (off_t)page);
		if (p == MAP_FAILED)
			return NULL;
		return (char *)p + (va - page);
	}

		void unmap_target(void *p, uintptr_t va, size_t length)
	{
		uintptr_t page = va & ~(uintptr_t)(getpagesize() - 1);
		size_t span = length + (size_t)(va - page);

		if (p)
			munmap((char *)p - (va - page), span);
	}

		int module_hide()
	{
		return (int)xfer(OP_MODULE_HIDE, (uintptr_t)0);
	}

		int module_show()
	{
		return (int)xfer(OP_MODULE_SHOW, (uintptr_t)0);
	}

		int module_state()
	{
		return (int)xfer(OP_MODULE_STATE, (uintptr_t)0);
	}

		int diag_text(char *buf, size_t len)
	{
		int n;

		if (!buf || len == 0) return -1;
		if (len > WIND_DIAG_MAX) len = WIND_DIAG_MAX;
		buf[0] = 0;
		n = (int)xfer(OP_DIAG, (uintptr_t)buf);
		if (n < 0) buf[0] = 0;
		return n;
	}

		int hide_file(const char *path) { return (int)xfer_impl(OP_HIDE_FILE, (uintptr_t)path); }

		int hide_process(pid_t target) { return (int)xfer_impl(OP_HIDE_PROCESS, (uintptr_t)target); }

		int unhide_all() { return (int)xfer_impl(OP_UNHIDE_ALL, 0); }

		int kgsl_hide(pid_t target) { return (int)xfer_impl(OP_KGSL_HIDE, (uintptr_t)target); }

		int kgsl_hook() { return (int)xfer_impl(OP_KGSL_HOOK, 0); }

		uintptr_t share_alloc(size_t size, uint32_t prot,
			      uintptr_t *target_out = nullptr,
			      size_t *allocated_out = nullptr)
	{
		SHAREMEM_REQUEST r;
		memset(&r, 0, sizeof(r));
		r.size = (uint64_t)size;
		r.protection = prot;
		if (xfer(OP_MEM_ALLOC, (uintptr_t)&r) != 0)
			return 0;
		if (target_out)    *target_out = (uintptr_t)r.target_address;
		if (allocated_out) *allocated_out = (size_t)r.allocated_size;
		return (uintptr_t)r.caller_address;
	}

		int share_free(uintptr_t target_address)
	{
		SHAREMEM_REQUEST r;
		memset(&r, 0, sizeof(r));
		r.target_address = (uint64_t)target_address;
		return (int)xfer(OP_MEM_FREE, (uintptr_t)&r);
	}

		int mem_alloc(SHAREMEM_REQUEST *req)
	{
		return req ? (int)xfer_impl(OP_MEM_ALLOC, (uintptr_t)req) : -1;
	}

		int mem_free(SHAREMEM_REQUEST *req)
	{
		return req ? (int)xfer_impl(OP_MEM_FREE, (uintptr_t)req) : -1;
	}

		int ipi_session(uint32_t tid, uint32_t capacity)
	{
		struct wind_ipi_req q;
		memset(&q, 0, sizeof(q));
		q.tid = tid;
		q.capacity = capacity;
		return (int)xfer_impl(OP_IPI_SESSION, (uintptr_t)&q);
	}

		int ipi_start(uint32_t interval_us) { return (int)xfer_impl(OP_IPI_START, interval_us); }

		int ipi_stop() { return (int)xfer_impl(OP_IPI_STOP, 0); }

		int ipibp_set(uint32_t slot, uint64_t addr, uint32_t ctl = IPIBP_BCR_PMC)
	{
		struct ipibp_req r;
		memset(&r, 0, sizeof(r));
		r.action = IPIBP_ACT_SET; r.slot = slot; r.addr = addr; r.ctl = ctl;
		return (int)xfer_impl(OP_IPIBP, (uintptr_t)&r);
	}

		int ipibp_enable(uint32_t slot)
	{
		struct ipibp_req r;
		memset(&r, 0, sizeof(r));
		r.action = IPIBP_ACT_ENABLE; r.slot = slot;
		return (int)xfer_impl(OP_IPIBP, (uintptr_t)&r);
	}

		int ipibp_disable(uint32_t slot)
	{
		struct ipibp_req r;
		memset(&r, 0, sizeof(r));
		r.action = IPIBP_ACT_DISABLE; r.slot = slot;
		return (int)xfer_impl(OP_IPIBP, (uintptr_t)&r);
	}

		int ipibp_clear()
	{
		struct ipibp_req r;
		memset(&r, 0, sizeof(r));
		r.action = IPIBP_ACT_CLEAR;
		return (int)xfer_impl(OP_IPIBP, (uintptr_t)&r);
	}

		int ipibp_query(struct ipibp_stat *out)
	{
		union {
			struct ipibp_req req;
			struct ipibp_stat stat;
		} u;
		int ret;

		if (!out)
			return -1;
		memset(&u, 0, sizeof(u));
		u.req.action = IPIBP_ACT_QUERY;
		ret = (int)xfer_impl(OP_IPIBP, (uintptr_t)&u);
		if (ret == 0)
			*out = u.stat;
		return ret;
	}

		struct pt_request {
		int32_t  tgid;
		uint32_t kind;	
		uint64_t va;
		uint64_t len;
	};

		struct pt_stat {
		int32_t  used;
		int32_t  tgid;
		uint64_t va;
		uint64_t len;
		uint32_t kind;
		uint32_t pad;
		uint64_t hits;
		uint64_t last_pc;
		uint64_t last_x0;
	};

		int pt_add(int32_t tgid, uint64_t va, uint64_t len, uint32_t kind)
	{
		struct pt_request r;
		memset(&r, 0, sizeof(r));
		r.tgid = tgid; r.va = va; r.len = len; r.kind = kind;
		return (int)xfer_impl(OP_PT_ADD, (uintptr_t)&r);
	}

		int pt_del(int32_t tgid, uint64_t va)
	{
		struct pt_request r;
		memset(&r, 0, sizeof(r));
		r.tgid = tgid; r.va = va;
		return (int)xfer_impl(OP_PT_DEL, (uintptr_t)&r);
	}

		int pt_clear(void) { return (int)xfer_impl(OP_PT_CLEAR, 0); }

		int pt_query(struct pt_stat *out, int max = 8)
	{
		(void)max;
		return (int)xfer_impl(OP_PT_QUERY, (uintptr_t)out);
	}

		int vinput_active(void) { return (int)xfer_impl(OP_VINPUT_ACTIVE, 0); }

		int touch(int32_t slot, int32_t x, int32_t y, int down)
	{
		touch_event_req r;
		memset(&r, 0, sizeof(r));
		r.slot = slot; r.x = x; r.y = y; r.down = down ? 1 : 0;
		return (int)xfer_impl(OP_TOUCH, (uintptr_t)&r);
	}

		int touch_down(int x, int y, int slot = 0) { return touch(slot, x, y, 1); }

		int touch_move(int x, int y, int slot = 0) { return touch(slot, x, y, 1); }

		int touch_up(int x, int y, int slot = 0) { return touch(slot, x, y, 0); }

		int touch_status(struct touch_status *out)
	{
		return out ? (int)xfer_impl(OP_TOUCH_STATUS, (uintptr_t)out) : -1;
	}

		int gyro_setup(uint32_t convert_offset, uint32_t sensor_api)
	{
		gyro_setup_req r;
		memset(&r, 0, sizeof(r));
		r.version = GYRO_ABI_VERSION;
		r.convert_offset = convert_offset;
		r.sensor_api = sensor_api;
		return (int)xfer_impl(OP_GYRO_SETUP, (uintptr_t)&r);
	}

		int gyro_motion(float x, float y, bool enabled)
	{
		gyro_motion_req r;
		union { float f; uint32_t u; } cx, cy;
		memset(&r, 0, sizeof(r));
		cx.f = x; cy.f = y;
		r.x = cx.u; r.y = cy.u; r.enabled = enabled ? 1 : 0;
		return (int)xfer_impl(OP_GYRO_MOTION, (uintptr_t)&r);
	}

		int gyro_get(gyro_state *out)
	{
		return out ? (int)xfer_impl(OP_GYRO_GET, (uintptr_t)out) : -1;
	}

		int gyro_disable() { return (int)xfer_impl(OP_GYRO_DISABLE, 0); }

		int gyro_sck_start() { return (int)xfer_impl(OP_GYRO_SCK_START, 0); }

		int gyro_sck_stop() { return (int)xfer_impl(OP_GYRO_SCK_STOP, 0); }

		int gyro_sck_cfg(const GYRO_SCK_CFG *cfg)
	{
		return cfg ? (int)xfer_impl(OP_GYRO_SCK_CFG, (uintptr_t)cfg) : -1;
	}

		int gyro_sck_stat(GYRO_SCK_STAT *out)
	{
		return out ? (int)xfer_impl(OP_GYRO_SCK_STAT, (uintptr_t)out) : -1;
	}

		int udp_init(int32_t pid, uint32_t min_payload, uint32_t max_payload)
	{
		udp_cap_init_req r;
		memset(&r, 0, sizeof(r));
		r.pid = pid; r.min_payload = min_payload; r.max_payload = max_payload;
		return (int)xfer_impl(OP_UDP_INIT, (uintptr_t)&r);
	}

		int udp_read(udp_cap_packet *pkts, uint32_t max_count,
		     uint32_t *out_count, uint64_t *captured, uint64_t *overflow)
	{
		udp_cap_read_req r;
		memset(&r, 0, sizeof(r));
		r.max_count = max_count;
		r.buf = (uint64_t)(uintptr_t)pkts;
		if (xfer_impl(OP_UDP_READ, (uintptr_t)&r) != 0)
			return -1;
		if (out_count) *out_count = r.out_count;
		if (captured)  *captured  = r.captured;
		if (overflow)  *overflow  = r.overflow;
		return 0;
	}

		int udp_stop() { return (int)xfer_impl(OP_UDP_STOP, 0); }

		int uxn(int32_t pid, uint32_t action, uintptr_t addr,
		uint64_t *orig_pte, uint32_t *state)
	{
		uxn_request r;
		memset(&r, 0, sizeof(r));
		r.pid = pid; r.action = action; r.addr = (uint64_t)addr;
		if (xfer_impl(OP_UXN, (uintptr_t)&r) != 0)
			return -1;
		if (orig_pte) *orig_pte = r.orig_pte;
		if (state)    *state    = r.state;
		return 0;
	}

		int uxn_arm(int32_t pid, uintptr_t addr, uint64_t *orig_pte)
	{
		return uxn(pid, UXN_ACTION_ARM, addr, orig_pte, NULL);
	}

		int uxn_disarm(int32_t pid, uintptr_t addr)
	{
		return uxn(pid, UXN_ACTION_DISARM, addr, NULL, NULL);
	}

		void frame_begin()
	{
		if (++frame_gen_ == 0) { frame_gen_ = 1; memset(frame_tab_, 0, sizeof(frame_tab_)); }
	}

		bool frame_read(uintptr_t addr, uint64_t &out)
	{
		frame_slot &s = frame_tab_[(addr >> 3) & (kFrameSlots - 1)];
		if (s.gen == frame_gen_ && s.addr == addr) { out = s.val; ++frame_hits_; return true; }
		if (!read(addr, &out, sizeof(out))) return false;
		s.addr = addr; s.val = out; s.gen = frame_gen_;
		return true;
	}

		template <typename T>
	bool frame_read(uintptr_t addr, T &out)
	{
		uint64_t v = 0;
		if (!frame_read(addr, v)) return false;
		out = (T)v;
		return true;
	}

		int frame_hits() const { return frame_hits_; }

		void frame_reset_stats() { frame_hits_ = 0; }

		bool snap_start(uintptr_t addr, int hz = 60)
	{
		snap_stop();
		snap_addr_ = addr;
		snap_hz_ = (hz < 1) ? 1 : (hz > 240 ? 240 : hz);
		snap_run_.store(true);
		snap_th_ = std::thread(&c_wind::snap_loop, this);
		return true;
	}

		void snap_stop()
	{
		snap_run_.store(false);
		if (snap_th_.joinable()) snap_th_.join();
	}

		void snap_loop()
	{
		const long period_us = 1000000L / snap_hz_;
		while (snap_run_.load(std::memory_order_relaxed)) {
			uint64_t tmp = 0;
			if (read(snap_addr_, &tmp, sizeof(tmp))) {
				snap_v_.store(tmp, std::memory_order_relaxed);
				snap_ok_.store(true, std::memory_order_relaxed);
			}
			usleep((useconds_t)period_us);
		}
	}

		uint64_t snap_u64() const { return (uint64_t)snap_v_.load(std::memory_order_relaxed); }

		template <typename T>
	T snap_value() const { return (T)snap_v_.load(std::memory_order_relaxed); }

		bool snap_fresh() const { return snap_ok_.load(std::memory_order_relaxed); }

		int ipi_stats(struct wind_ipi_stats *out) { return out ? (int)xfer_impl(OP_IPI_STATS, (uintptr_t)out) : -1; }

		int ipi_read(struct wind_ipi_fp_regs *out) { return out ? (int)xfer_impl(OP_IPI_READ, (uintptr_t)out) : -1; }

		int ipi_write(struct wind_ipi_fp_regs *in) { return in ? (int)xfer_impl(OP_IPI_WRITE, (uintptr_t)in) : -1; }

private:
	int fd;
	pid_t pid;
	bool bound;
	pthread_mutex_t mtx;

	enum { kFrameSlots = 2048 };
	struct frame_slot { uintptr_t addr; uint64_t val; uint32_t gen; uint32_t pad; };
	frame_slot frame_tab_[kFrameSlots];
	uint32_t frame_gen_ = 1;
	int frame_hits_ = 0;
	uintptr_t snap_addr_ = 0;
	int snap_hz_ = 60;
	std::atomic<uint64_t> snap_v_{0};
	std::atomic<bool> snap_ok_{false};
	std::atomic<bool> snap_run_{false};
	std::thread snap_th_;
};

#endif
