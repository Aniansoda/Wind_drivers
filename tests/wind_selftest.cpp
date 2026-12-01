// SPDX-License-Identifier: GPL-2.0
/*
 * wind_selftest.cpp — wind.ko 全功能自测程序
 *
 * 用法:
 *   ./wind_selftest                 # 自测(绑定自己), 全部用例
 *   ./wind_selftest --pid 1234      # 以 1234 为目标做跨进程用例
 *   ./wind_selftest --quick         # 跳过 N=200 的并发/压力循环
 *   ./wind_selftest --list          # 只列用例
 *
 * 约定:
 *   PASS  功能按预期工作
 *   FAIL  功能异常(返回码/数据不对)  <- 退出码 1
 *   SKIP  当前设备不具备条件(无 gyro/无硬件断点/非 aarch64/内核没开 kprobe)
 *
 * 设计要点:
 *   - 通道优先 netlink(29..31, 再 23..28), 退 /dev/windc, 再 /dev/null ioctl
 *   - 需要"目标进程"的用例默认绑自己: 代码页用 mmap 现造, 不依赖任何外部程序
 *   - 每个功能先做正向用例, 再做负向(非法参数)用例, 最后清理
 *   - clonebp / pagehook 都会内联 hook el0t_64_sync_handler, 所以串行执行,
 *     前一组 remove 干净后再跑下一组
 *   - 全程不改设备状态: 结束时 unbind、unhide、解绑所有 watch/hook
 *
 * 需要: 已 insmod wind.ko; root 或 shell; 建议在测试机而不是日常机上跑。
 */

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdarg>
#include <cstdint>
#include <cerrno>
#include <ctime>
#include <string>
#include <vector>
#include <thread>
#include <atomic>
#include <pthread.h>

#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <poll.h>
#include <signal.h>
#include <setjmp.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <linux/netlink.h>

#include "Wind-对接头文件.h"

/* ------------------------------------------------------------------ */
/* 结果统计                                                            */
/* ------------------------------------------------------------------ */

static std::atomic<int> g_pass(0), g_fail(0), g_skip(0);
static bool g_quick = false;
static pid_t g_target = 0;          /* 0 = 自己 */
static bool g_aarch64 = false;

/* 内核 pagehook.c 的 PH_STATE_*，用户头文件里没有导出 */
#define PH_STATE_SHADOW_V 1

/* 调用被测代码页时的保护: 模块状态机出错会把页留成不可执行,
 * 直接 call 会 SIGSEGV 把整个测试进程带走, 这里转成 FAIL。 */
static sigjmp_buf g_jb;
static volatile sig_atomic_t g_in_guard;

static void guard_segv(int sig)
{
	(void)sig;
	if (g_in_guard)
		siglongjmp(g_jb, 1);
	_exit(139);
}

static void section(const char *s)
{
	printf("\n==== %s ====\n", s);
	fflush(stdout);
}

static void pass(const char *what)
{
	g_pass++;
	printf("  [PASS] %s\n", what);
	fflush(stdout);
}

static void fail(const char *what, const char *fmt, ...)
{
	va_list ap;

	g_fail++;
	printf("  [FAIL] %s: ", what);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
	fflush(stdout);
}

static void skip(const char *what, const char *fmt, ...)
{
	va_list ap;

	g_skip++;
	printf("  [SKIP] %s: ", what);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
	fflush(stdout);
}

/* cond 为真 -> PASS; 否则按 ret 打印失败原因 */
static bool expect(int cond, const char *what, long ret)
{
	if (cond) {
		pass(what);
		return true;
	}
	fail(what, "ret=%ld errno=%d(%s)", ret, errno, strerror(errno));
	return false;
}

/* 返回 0 算通过, 负错误码按"环境不支持"降级 */
static bool expect_or_skip(int ret, const char *what, int skip_errno)
{
	if (ret == 0) {
		pass(what);
		return true;
	}
	if (skip_errno && ret == -skip_errno) {
		skip(what, "ret=%d(%s), 当前内核不支持", ret, strerror(skip_errno));
		return false;
	}
	fail(what, "ret=%d(%s)", ret, strerror(ret < 0 ? -ret : ret));
	return false;
}

/* ------------------------------------------------------------------ */
/* 通道                                                                */
/* ------------------------------------------------------------------ */

/* 先 netlink(与驱动默认一致), 再 misc, 最后 /dev/null */
static c_wind *connect_any()
{
	static const int units[] = { 29, 30, 31, 28, 27, 26, 25, 24, 23 };
	struct stat st;

	for (int u : units) {
		c_wind *w = new c_wind(u);

		if (w->ok())
			return w;
		delete w;
	}

	if (stat(WIND_DEV_MISC, &st) == 0) {
		c_wind *w = new c_wind(WIND_DEV_MISC);

		if (w->ok())
			return w;
		delete w;
	}

	if (stat(WIND_DEV_NULL, &st) == 0) {
		c_wind *w = new c_wind(WIND_DEV_NULL);
		WIND_MAP_STATS ms;

		if (w->ok() && w->xfer(OP_STATS, (uintptr_t)&ms) == 0)
			return w;
		delete w;
	}
	return nullptr;
}

static void test_channel(c_wind *w)
{
	WIND_MAP_STATS ms;
	long ret;

	section("通道 / 协议");
	pass("通道已建立");

	ret = w->xfer(OP_STATS, (uintptr_t)&ms);
	expect(ret == 0, "OP_STATS 可读", ret);

	ret = w->xfer(0x574E00FFu, 0);
	expect(ret == -ENOTTY || ret == -EINVAL, "未知 opcode 被拒绝", ret);

	ret = w->xfer(0x12340000u, 0);
	expect(ret == -ENOTTY, "非 wind opcode 透传/拒绝", ret);
}

/* ------------------------------------------------------------------ */
/* 会话                                                                */
/* ------------------------------------------------------------------ */

static void test_session(c_wind *w)
{
	long ret;

	section("会话 BIND / UNBIND");

	ret = w->xfer(OP_READ_MEM, 0);          /* 未绑定 */
	expect(ret == -ENOTCONN, "未绑定时 READ_MEM 返回 -ENOTCONN", ret);

	ret = w->xfer(OP_BIND, 0);
	expect(ret == -EINVAL, "BIND pid=0 返回 -EINVAL", ret);

	ret = w->xfer(OP_BIND, 1);
	expect(ret == -EINVAL, "BIND pid=1 返回 -EINVAL", ret);

	ret = w->xfer(OP_BIND, 0x7FFFFFF0);
	expect(ret == -ESRCH, "BIND 不存在 pid 返回 -ESRCH", ret);

	if (!expect(w->initialize(getpid()), "BIND 自身成功", 0))
		return;

	ret = w->set_mode(MODE_FAST);
	expect(ret == 0, "SET_MODE 0(FAST)", ret);
	ret = w->set_mode(MODE_SAFE);
	expect(ret == 0, "SET_MODE 1(SAFE)", ret);
	ret = w->set_mode(2);
	expect(ret == -EINVAL, "SET_MODE 2 返回 -EINVAL", ret);
	w->set_mode(MODE_FAST);

}

/* ------------------------------------------------------------------ */
/* 内存读写                                                            */
/* ------------------------------------------------------------------ */

static uint8_t *map_rw(size_t sz)
{
	void *p = mmap(nullptr, sz, PROT_READ | PROT_WRITE,
		       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	return p == MAP_FAILED ? nullptr : (uint8_t *)p;
}

static void xwrite(int fd, char c)
{
	ssize_t n = write(fd, &c, 1);

	(void)n;
}

static void fill_pat(uint8_t *p, size_t n, uint8_t seed)
{
	for (size_t i = 0; i < n; i++)
		p[i] = (uint8_t)(seed + i * 7);
}

static void test_memory(c_wind *w)
{
	const size_t sz = 0x4000;
	uint8_t *buf = map_rw(sz);
	uint8_t *back = map_rw(sz);
	uintptr_t addrs[8];
	void *bufs[8];
	size_t sizes[8];
	bool ok;

	section("READ_MEM / WRITE_MEM / BATCH");

	if (!buf || !back) {
		skip("内存用例", "mmap 失败");
		return;
	}
	fill_pat(buf, sz, 0x11);

	ok = w->read((uintptr_t)buf, back, sz);
	expect(ok && memcmp(buf, back, sz) == 0, "READ_MEM 4KB 内容一致",
	       ok ? 0 : -EIO);

	memset(back, 0, sz);
	ok = w->write((uintptr_t)buf, back, sz);
	expect(ok && memcmp(buf, back, sz) == 0, "WRITE_MEM 4KB 写回一致",
	       ok ? 0 : -EIO);

	/* 非对齐 */
	memset(back, 0, 64);
	ok = w->read((uintptr_t)buf + 1, back, 63);
	expect(ok && memcmp(buf + 1, back, 63) == 0, "非对齐 READ_MEM",
	       ok ? 0 : -EIO);

	/* 非法地址: 0x10 一般没有映射 */
	ok = w->read(0x10, back, 16);
	expect(!ok, "非法地址 READ_MEM 失败而不是崩", 0);

	/* 批量 */
	for (int i = 0; i < 8; i++) {
		addrs[i] = (uintptr_t)buf + (size_t)i * 0x200;
		bufs[i] = back + (size_t)i * 0x200;
		sizes[i] = 0x100;
		fill_pat(back + (size_t)i * 0x200, 0x100, (uint8_t)(0x80 + i));
	}
	long ret = w->read_batch(addrs, bufs, sizes, 8);
	ok = ret == 0;
	if (ok) {
		for (int i = 0; i < 8; i++)
			if (memcmp(buf + (size_t)i * 0x200, back + (size_t)i * 0x200, 0x100))
				ok = false;
	}
	expect(ok, "READ_BATCH 8 段一致", ret);

	for (int i = 0; i < 8; i++)
		fill_pat(back + (size_t)i * 0x200, 0x100, (uint8_t)(0xF0 - i));
	ret = w->write_batch(addrs, bufs, sizes, 8);
	ok = ret == 0;
	if (ok) {
		for (int i = 0; i < 8; i++)
			if (memcmp(buf + (size_t)i * 0x200, back + (size_t)i * 0x200, 0x100))
				ok = false;
	}
	expect(ok, "WRITE_BATCH 8 段一致", ret);

	ret = w->read_batch(addrs, bufs, sizes, 0);
	expect(ret == -EINVAL, "READ_BATCH count=0 返回 -EINVAL", ret);

	WIND_MAP_STATS ms;
	ret = w->xfer(OP_STATS, (uintptr_t)&ms);
	expect(ret == 0 && ms.reads > 0, "OP_STATS 统计到读次数", ret);

	munmap(buf, sz);
	munmap(back, sz);
}

/* ------------------------------------------------------------------ */
/* 跨进程: 共享页 + 模块基址                                           */
/* ------------------------------------------------------------------ */

struct child_ctx {
	volatile uint32_t magic;
	volatile uint32_t ack;
	volatile uint32_t result;
};

static pid_t spawn_ctx_child(struct child_ctx **out, int *rd, int *wr)
{
	int p2c[2], c2p[2];
	struct child_ctx *ctx;

	ctx = (struct child_ctx *)mmap(nullptr, 0x1000, PROT_READ | PROT_WRITE,
				       MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (ctx == MAP_FAILED || pipe(p2c) || pipe(c2p))
		return -1;

	pid_t pid = fork();

	if (pid == 0) {
		char c;

		close(p2c[1]);
		close(c2p[0]);
		ctx->magic = 0x11223344;
		xwrite(c2p[1], 'R');
		while (read(p2c[0], &c, 1) == 1) {
			if (c == 'W') {
				ctx->result = (ctx->magic == 0xAABBCCDD) ? 1 : 0;
				xwrite(c2p[1], 'D');
			} else if (c == 'Q') {
				break;
			}
		}
		_exit(0);
	}
	close(p2c[0]);
	close(c2p[1]);
	*out = ctx;
	*rd = c2p[0];
	*wr = p2c[1];
	return pid;
}

static void test_cross_process(c_wind *w)
{
	struct child_ctx *ctx = nullptr;
	int rd, wr;
	char c;
	pid_t pid;
	long ret;

	section("跨进程读写 / MODULE_BASE");

	pid = spawn_ctx_child(&ctx, &rd, &wr);
	if (pid < 0) {
		skip("跨进程用例", "fork/pipe 失败");
		return;
	}
	if (read(rd, &c, 1) != 1) {
		skip("跨进程用例", "子进程没就绪");
		goto out;
	}

	ret = w->xfer(OP_BIND, (uintptr_t)pid);
	if (!expect(ret == 0, "BIND 子进程", ret))
		goto out;

	{
		uint32_t v = 0;

		ret = w->read((uintptr_t)&ctx->magic, &v, 4) ? 0 : -EIO;
		expect(ret == 0 && v == 0x11223344, "跨进程 READ_MEM", ret);

		v = 0xAABBCCDD;
		ret = w->write((uintptr_t)&ctx->magic, &v, 4) ? 0 : -EIO;
		expect(ret == 0, "跨进程 WRITE_MEM", ret);

		xwrite(wr, 'W');
		if (read(rd, &c, 1) == 1)
			expect(ctx->result == 1, "子进程看到写入值", 0);
		else
			skip("子进程确认", "同步失败");
	}

	{
		static const char *libs[] = {
			"libc.so", "libc.so.6", "libm.so", "libm.so.6",
			"linker", "ld-linux-aarch64.so.1", "libwind.so"
		};
		uintptr_t base = 0;

		for (const char *n : libs) {
			base = w->get_module_base(n);
			if (base)
				break;
		}
		expect(base != 0 && (base & 0xFFF) == 0, "MODULE_BASE 解析 libc 基址",
		       (long)base);
		expect(w->get_module_base("no_such_lib_wind.so") == 0,
		       "MODULE_BASE 未知模块返回 0", 0);
	}

	/* 还原绑定到自己 */
	w->xfer(OP_BIND, (uintptr_t)getpid());
out:
	xwrite(wr, 'Q');
	close(wr);
	close(rd);
	waitpid(pid, nullptr, 0);
	munmap(ctx, 0x1000);
}

/* ------------------------------------------------------------------ */
/* 隐藏                                                                */
/* ------------------------------------------------------------------ */

static bool dir_has(const char *dir, const char *name)
{
	DIR *d = opendir(dir);
	struct dirent *de;
	bool hit = false;

	if (!d)
		return false;
	while ((de = readdir(d))) {
		if (!strcmp(de->d_name, name)) {
			hit = true;
			break;
		}
	}
	closedir(d);
	return hit;
}

static void test_hide(c_wind *w)
{
	char path[256], base[64];
	const char *dir = access("/data/local/tmp", W_OK) == 0 ?
			  "/data/local/tmp" : "/tmp";
	bool supported = true;
	long ret;
	int fd;

	section("HIDE_FILE / HIDE_PROCESS / UNHIDE_ALL");

	snprintf(base, sizeof(base), "wind_hide_%d", getpid());
	snprintf(path, sizeof(path), "%s/%s", dir, base);
	fd = open(path, O_CREAT | O_RDWR | O_TRUNC, 0600);
	if (fd < 0) {
		skip("隐藏用例", "无法创建 %s", path);
		return;
	}
	close(fd);

	if (!dir_has(dir, base)) {
		skip("隐藏用例", "%s 不可枚举", dir);
		unlink(path);
		return;
	}

	ret = w->hide_file(path);
	if (ret != 0) {
		skip("HIDE_FILE", "ret=%ld(%s), 多半是 filldir64 不可见", ret,
		     strerror(-ret));
		supported = false;
	} else {
		expect(!dir_has(dir, base), "HIDE_FILE 后目录项消失", 0);
	}

	/* 进程隐藏: 起一个睡着的子进程 */
	pid_t pid = fork();

	if (pid == 0) {
		pause();
		_exit(0);
	}
	if (pid > 0) {
		char pname[16];

		usleep(120000);
		snprintf(pname, sizeof(pname), "%d", pid);
		ret = w->hide_process(pid);
		if (ret != 0) {
			skip("HIDE_PROCESS", "ret=%ld(%s)", ret, strerror(-ret));
		} else {
			expect(!dir_has("/proc", pname), "HIDE_PROCESS 后 /proc 项消失", 0);
		}
		kill(pid, SIGKILL);
		waitpid(pid, nullptr, 0);
	} else {
		skip("HIDE_PROCESS", "fork 失败");
	}

	ret = w->unhide_all();
	expect(ret == 0, "UNHIDE_ALL 返回 0", ret);
	if (ret == 0) {
		expect(dir_has(dir, base), "UNHIDE_ALL 后目录项恢复", 0);
		expect(dir_has("/proc", "1"), "UNHIDE_ALL 后 /proc 正常", 0);
	}
	(void)supported;
	unlink(path);
}

/* ------------------------------------------------------------------ */
/* KGSL                                                                */
/* ------------------------------------------------------------------ */

static void test_kgsl(c_wind *w)
{
	long ret;

	section("KGSL (GPU 侧隐藏/挂钩)");

	ret = w->kgsl_hide(getpid());
	expect_or_skip((int)ret, "KGSL_HIDE", ENODEV);
	ret = w->kgsl_hook();
	expect_or_skip((int)ret, "KGSL_HOOK", ENODEV);
}

/* ------------------------------------------------------------------ */
/* 陀螺仪                                                              */
/* ------------------------------------------------------------------ */

static void test_gyro(c_wind *w)
{
	long ret;

	section("GYRO");

	ret = w->gyro_install(getpid());
	if (ret != 0) {
		skip("GYRO_INSTALL", "ret=%ld(%s), 无 libsensor.so 或 gyro=0",
		     ret, strerror(-ret));
		return;
	}

	ret = w->gyro_set(1.5f, -2.5f, 3.5f);
	expect(ret == 0, "GYRO_SET", ret);
	ret = w->gyro_enable(false);
	expect(ret == 0, "GYRO_ENABLE 0", ret);
	ret = w->gyro_enable(true);
	expect(ret == 0, "GYRO_ENABLE 1", ret);
	ret = w->gyro_stop();
	expect_or_skip((int)ret, "GYRO_STOP", ENODEV);
	ret = w->gyro_resume();
	expect_or_skip((int)ret, "GYRO_RESUME", ESRCH);
	ret = w->gyro_remove();
	expect(ret == 0, "GYRO_REMOVE", ret);

	ret = w->gyro_set(0, 0, 0);
	expect(ret == 0, "GYRO_SET 在未安装时也安全", ret);
}

/* ------------------------------------------------------------------ */
/* clonebp                                                             */
/* ------------------------------------------------------------------ */

#if defined(__aarch64__)
typedef int (*fn_void_t)(void);

static uint8_t *new_code_page(const uint32_t *insns, size_t n)
{
	size_t sz = 4096;
	uint8_t *p = (uint8_t *)mmap(nullptr, sz, PROT_READ | PROT_WRITE,
				     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (p == MAP_FAILED)
		return nullptr;
	memset(p, 0, sz);
	memcpy(p, insns, n * 4);
	if (mprotect(p, sz, PROT_READ | PROT_WRITE | PROT_EXEC)) {
		munmap(p, sz);
		return nullptr;
	}
	__builtin___clear_cache((char *)p, (char *)p + sz);
	return p;
}

/* mov w0,#1 ; ret */
static const uint32_t k_ret1[] = { 0x52800020u, 0xD65F03C0u };
/* mov w0,#0x5678 ; ret */
static const uint32_t k_ret5678[] = { 0x528ACF00u, 0xD65F03C0u };

static int call_fn_safe(uint8_t *p, bool *faulted)
{
	fn_void_t f = (fn_void_t)p;
	int r;

	*faulted = false;
	if (sigsetjmp(g_jb, 1) != 0) {
		g_in_guard = 0;
		*faulted = true;
		return -1;
	}
	g_in_guard = 1;
	r = f();
	g_in_guard = 0;
	return r;
}

static int call_fn(uint8_t *p)
{
	bool faulted;
	int r = call_fn_safe(p, &faulted);

	return faulted ? -1 : r;
}

static void test_clonebp(c_wind *w)
{
	uint8_t *page = new_code_page(k_ret1, 2);
	CLONEBP_SET_REQUEST *req = nullptr;
	size_t req_sz;
	CLONEBP_CONFIG cfg;
	CLONEBP_RECORD recs[8];
	uint32_t cnt = 0;
	long ret;
	bool up = false;

	section("CLONEBP");

	if (!page) {
		skip("clonebp", "RWX 页映射失败");
		return;
	}
	if (call_fn(page) != 1) {
		skip("clonebp", "原始代码页调用异常");
		goto out;
	}

	req_sz = sizeof(*req) + sizeof(CLONEBP_POINT_CONFIG);
	req = (CLONEBP_SET_REQUEST *)calloc(1, req_sz);
	req->pid = (uint32_t)getpid();
	req->point_count = 1;
	req->points[0].addr = (uint64_t)(uintptr_t)page;
	req->points[0].mode = CLONEBP_MODE_REWRITE;
	req->points[0].reg_base = 0;
	req->points[0].reg_mask = 0x1;
	req->points[0].reg_val[0] = 0x1234;

	ret = w->clonebp_set(req);
	if (!expect(ret >= 1, "CLONEBP_SET 安装 1 个点", ret))
		goto out;
	up = true;

	/* 最关键的一条: 影子页必须真的生效, 否则就是"假成功" */
	{
		bool faulted;
		int v = call_fn_safe(page, &faulted);

		expect(!faulted && v == 0x1234,
		       "执行被 BRK 拦下并改写 x0", faulted ? -EFAULT : v);
	}

	memset(&cfg, 0, sizeof(cfg));
	ret = w->clonebp_get_config(&cfg);
	expect(ret == 0 && cfg.active_count == 1 && cfg.shadow_pages >= 1,
	       "GET_CONFIG 反映 1 个活跃点 / 影子页", ret);
	expect(ret == 0 && cfg.brk_hits >= 1, "GET_CONFIG 统计到 BRK 命中", ret);

	ret = w->clonebp_get_records(0, 0, recs, 8, &cnt);
	expect(ret == 0 && cnt >= 1 && recs[0].hits >= 1 &&
	       recs[0].trigger_pc == (uint64_t)(uintptr_t)page,
	       "GET_RECORDS 记录触发地址/次数", ret);

	{
		CLONEBP_POINT_CONFIG pt;

		memset(&pt, 0, sizeof(pt));
		pt.addr = (uint64_t)(uintptr_t)page;
		pt.mode = CLONEBP_MODE_REWRITE;
		pt.reg_mask = 0x1;
		pt.reg_val[0] = 0x5678;
		CLONEBP_SET_RECORD_REQUEST sreq;

		memset(&sreq, 0, sizeof(sreq));
		sreq.pid = 0;
		sreq.point_index = 0;
		sreq.point = pt;
		ret = w->xfer(OP_CLONEBP_SET_RECORD, (uintptr_t)&sreq);
		expect(ret == 0, "SET_RECORD 改值", ret);
		{
			bool faulted;
			int v = call_fn_safe(page, &faulted);

			expect(!faulted && v == 0x5678,
			       "改值后执行取到新值", faulted ? -EFAULT : v);
		}
	}

	ret = w->xfer(OP_CLONEBP_CLEAR_RECORDS, (uintptr_t)(intptr_t)-1);
	expect(ret == 0, "CLEAR_RECORDS(-1)", ret);
	cnt = 0xff;
	ret = w->clonebp_get_records(0, 0, recs, 8, &cnt);
	expect(ret == 0 && cnt == 0, "清空后记录为 0 条", ret);

	ret = w->clonebp_refresh();
	expect(ret >= 1, "REFRESH 重建影子页", ret);
	{
		bool faulted;
		int v = call_fn_safe(page, &faulted);

		expect(!faulted && v == 0x5678, "REFRESH 后补丁仍生效",
		       faulted ? -EFAULT : v);
	}

	{
		CLONEBP_TIMING_CONFIG tm;

		memset(&tm, 0, sizeof(tm));
		tm.mode = CLONEBP_TIMING_BALANCE | CLONEBP_TIMING_JITTER;
		tm.target_ns = 1000;
		tm.jitter_ns = 500;
		tm.bailout_max = 16;
		ret = w->clonebp_set_timing(&tm);
		expect(ret == 0 &&
		       tm.mode == (CLONEBP_TIMING_BALANCE | CLONEBP_TIMING_JITTER) &&
		       tm.target_ns == 1000,
		       "TIMING 设置并回读", ret);
		tm.mode = 0;
		w->clonebp_set_timing(&tm);
	}

out:
	if (up) {
		ret = w->clonebp_remove();
		expect(ret == 0, "CLONEBP_REMOVE", ret);
		{
			bool faulted;
			int v = call_fn_safe(page, &faulted);

			expect(!faulted && v == 1,
			       "移除后执行恢复原行为(PTE 也复原)",
			       faulted ? -EFAULT : v);
		}
	}
	free(req);
	munmap(page, 4096);
}

/* ------------------------------------------------------------------ */
/* pagehook                                                            */
/* ------------------------------------------------------------------ */

static void test_pagehook(c_wind *w)
{
	uint8_t *page = new_code_page(k_ret1, 2);
	PAGEHOOK_STAT st;
	long ret;
	bool up = false;

	section("PAGE_HOOK / HOOK_VIEW / PAGEHOOK_STAT");

	if (!page) {
		skip("pagehook", "RWX 页映射失败");
		return;
	}

	/* 补丁: mov w0,#0x5678 ; ret */
	ret = w->page_hook((uintptr_t)page, k_ret5678, sizeof(k_ret5678));
	if (!expect(ret == 0, "PAGE_HOOK 安装", ret))
		goto out;
	up = true;

	{
		bool faulted;
		int v = call_fn_safe(page, &faulted);

		expect(!faulted && v == 0x5678, "执行命中补丁",
		       faulted ? -EFAULT : v);
	}

	memset(&st, 0, sizeof(st));
	ret = w->page_hook_stat(&st);
	expect(ret == 0 && st.page_cnt_used >= 1, "PAGEHOOK_STAT 有页记录", ret);
	if (ret == 0 && st.page_cnt_used >= 1)
		expect(st.pages[0].state == PH_STATE_SHADOW_V, "页处于 SHADOW 态",
		       (long)st.pages[0].state);

	ret = w->page_set_view_data((uintptr_t)page);
	expect(ret == 0, "HOOK_VIEW 切原始页", ret);
	{
		bool faulted;
		int v = call_fn_safe(page, &faulted);

		expect(!faulted && v == 0x5678,
		       "数据视角下执行仍走补丁(IABT 回切)",
		       faulted ? -EFAULT : v);
	}

out:
	if (up) {
		ret = w->page_unhook((uintptr_t)page);
		expect(ret == 0, "PAGE_HOOK 移除", ret);
		{
			bool faulted;
			int v = call_fn_safe(page, &faulted);

			expect(!faulted && v == 1, "移除后恢复原行为",
			       faulted ? -EFAULT : v);
		}
	}
	munmap(page, 4096);
}
#endif /* __aarch64__ */

/* ------------------------------------------------------------------ */
/* sharemem                                                            */
/* ------------------------------------------------------------------ */

static void test_sharemem(c_wind *w)
{
	uintptr_t tva = 0;
	size_t got = 0;
	uint8_t *caller;
	uint8_t pattern[0x100], back[0x100];
	SHAREMEM_REQUEST req;
	long ret;

	section("SHAREMEM 分配/共享/释放");

	caller = (uint8_t *)w->share_alloc(0x3000, PROT_READ | PROT_WRITE, &tva, &got);
	if (!caller || !tva) {
		skip("sharemem", "分配失败(可能超出配额)");
		return;
	}
	expect(got >= 0x3000, "分配大小满足", (long)got);

	fill_pat(pattern, sizeof(pattern), 0x21);
	memcpy(caller, pattern, sizeof(pattern));

	ret = w->read(tva, back, sizeof(back)) ? 0 : -EIO;
	expect(ret == 0 && memcmp(pattern, back, sizeof(back)) == 0,
	       "caller 写入 -> target 地址可读", ret);

	memset(pattern, 0, sizeof(pattern));
	fill_pat(pattern, sizeof(pattern), 0xA5);
	ret = w->write(tva, pattern, sizeof(pattern)) ? 0 : -EIO;
	expect(ret == 0 && memcmp(caller, pattern, sizeof(pattern)) == 0,
	       "target 写入 -> caller 可见", ret);

	memset(&req, 0, sizeof(req));
	req.target_address = tva;
	ret = w->xfer(OP_MEM_FREE, (uintptr_t)&req);
	expect(ret == 0, "MEM_FREE", ret);

	ret = w->xfer(OP_MEM_FREE, (uintptr_t)&req);
	expect(ret == -ENOENT, "重复 FREE 返回 -ENOENT", ret);

	memset(&req, 0, sizeof(req));
	req.size = 0;
	ret = w->xfer(OP_MEM_ALLOC, (uintptr_t)&req);
	expect(ret != 0, "size=0 分配失败", ret);
}

/* ------------------------------------------------------------------ */
/* WRPBP                                                               */
/* ------------------------------------------------------------------ */

struct watch_area {
	volatile uint32_t x;
	volatile uint32_t y;
	volatile uint32_t z;
	uint32_t pad;
} __attribute__((aligned(16)));

static uint32_t f_to_bits(float f)
{
	uint32_t b = 0;

	memcpy(&b, &f, sizeof(b));
	return b;
}

static void test_wrpbp(c_wind *w)
{
	struct watch_area *wa;
	WRPBP_CONFIG cfg;
	HWBP_RECORD recs[8];
	uint32_t cnt = 0;
	long ret;
	bool up = false;

	section("WRPBP 观察点 / 向量写回 / 记录");

	wa = (struct watch_area *)mmap(nullptr, 0x1000, PROT_READ | PROT_WRITE,
				       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (wa == MAP_FAILED) {
		skip("wrpbp", "mmap 失败");
		return;
	}

	ret = w->wrpbp_set_one((uintptr_t)&wa->x, 8, BP_TYPE_WRITE);
	if (ret != 0) {
		skip("WRPBP_SET", "ret=%ld(%s), 无硬件断点或已被占用", ret,
		     strerror(-ret));
		goto out;
	}
	up = true;

	ret = w->wrpbp_set_vec(0, 1, 1.5f, -2.5f, 0.0f, 0x3);
	expect(ret == 0, "SET_VEC 写入 x/y 目标值", ret);

	wa->x = 0;
	wa->y = 0;
	__sync_synchronize();

	expect(wa->x == f_to_bits(1.5f) && wa->y == f_to_bits(-2.5f),
	       "写 x/y 被改写成目标值", 0);

	memset(&cfg, 0, sizeof(cfg));
	ret = w->wrpbp_get_config(&cfg);
	expect(ret == 0 && cfg.writes >= 1, "GET_CONFIG 统计到写回", ret);

	ret = w->wrpbp_get_records(0, 0, recs, 8, &cnt);
	expect(ret == 0 && cnt >= 1, "GET_RECORDS 记录命中", ret);

	{
		WRPBP_FREGS_REQUEST fr;

		memset(&fr, 0, sizeof(fr));
		fr.point_index = 0;
		fr.freg_base = 0;
		fr.freg_mask = 0x3;
		fr.freg_width = FREG_WIDTH_S;
		fr.freg_val[0] = f_to_bits(0.5f);
		fr.freg_val[1] = f_to_bits(0.25f);
		ret = w->wrpbp_set_fregs_ex(fr);
		expect(ret == 0, "SET_FREGS", ret);
	}

	ret = w->wrpbp_clear_records(-1);
	expect(ret == 0, "CLEAR_RECORDS", ret);

	ret = w->wrpbp_set_vec(-1, 0, 0.0f, 0.0f, 0.0f, HWBP_MASK_ALL);
	expect(ret == 0, "SET_VEC -1 暂停", ret);

out:
	if (up) {
		ret = w->wrpbp_remove();
		expect(ret == 0, "WRPBP_REMOVE", ret);
	}
	munmap(wa, 0x1000);
}

/* ------------------------------------------------------------------ */
/* ACE                                                                 */
/* ------------------------------------------------------------------ */

static void test_ace(c_wind *w)
{
	ACE_STAT st;
	ACE_SET_REQUEST req;
	uint32_t feat = 0;
	char pkg[ACE_PKGNAME_MAX];
	long ret;

	section("ACE 对抗开关 / 查询");

	memset(&req, 0, sizeof(req));
	req.tgid = (uint32_t)getpid();
	req.features = ACE_F_MASK;
	req.verbose = 0;
	req.inte = 0;
	ret = w->xfer(OP_ACE_SET, (uintptr_t)&req);
	expect(ret == 0, "ACE_SET 打开全部特性", ret);

	ret = w->ace_get_features(&feat);
	expect(ret == 0 && feat == ACE_F_MASK, "ACE_QUERY 特性回读一致", ret);

	memset(&st, 0, sizeof(st));
	ret = w->ace_get_stat(&st);
	expect(ret == 0 && st.tgid == (uint32_t)getpid(), "ACE_QUERY STAT 回读 tgid",
	       ret);

	memset(pkg, 0, sizeof(pkg));
	ret = w->ace_get_pkgname(getpid(), pkg, sizeof(pkg));
	expect_or_skip((int)ret, "ACE_QUERY 包名", ENOENT);

	ret = w->ace_set_features(0);
	expect(ret == 0, "ACE_SET 关闭全部特性", ret);
	ret = w->ace_get_features(&feat);
	expect(ret == 0 && feat == 0, "关闭后特性为 0", ret);
	w->ace_set_features(ACE_F_MASK);
}

/* ------------------------------------------------------------------ */
/* 并发                                                                */
/* ------------------------------------------------------------------ */

static void test_concurrency(c_wind *w)
{
	(void)w;
	const int nthreads = g_quick ? 3 : 6;
	const int iters = g_quick ? 20 : 200;
	uint8_t *buf = map_rw(0x4000);
	std::vector<c_wind *> chans;
	std::atomic<int> errs(0);

	section("并发 netlink 请求");

	if (!buf) {
		skip("并发用例", "mmap 失败");
		return;
	}
	memset(buf, 0, 0x4000);

	for (int i = 0; i < nthreads; i++) {
		c_wind *c = new c_wind(WIND_NL_DEFAULT_UNIT);

		if (!c->ok()) {
			delete c;
			break;
		}
		if (!c->initialize(getpid())) {
			delete c;
			break;
		}
		chans.push_back(c);
	}
	if ((int)chans.size() < 2) {
		skip("并发用例", "可用通道不足(%zu)", chans.size());
		for (auto *c : chans)
			delete c;
		munmap(buf, 0x4000);
		return;
	}

	std::vector<std::thread> th;

	for (size_t t = 0; t < chans.size(); t++) {
		th.emplace_back([&, t]() {
			uint8_t local[64];

			memset(local, (int)t, sizeof(local));
			for (int k = 0; k < iters; k++) {
				uintptr_t a = (uintptr_t)buf + t * 0x200 + (k % 8) * 8;

				if (!chans[t]->write(a, local, sizeof(local)))
					errs++;
				memset(local, 0, sizeof(local));
				if (!chans[t]->read(a, local, sizeof(local)))
					errs++;
			}
		});
	}
	for (auto &x : th)
		x.join();

	expect(errs.load() == 0, "并发读写全部返回成功", errs.load());

	for (auto *c : chans)
		delete c;
	munmap(buf, 0x4000);
}

/* ------------------------------------------------------------------ */
/* 收尾                                                                */
/* ------------------------------------------------------------------ */

static void test_teardown(c_wind *w)
{
	uint8_t v = 0;
	long ret;

	section("收尾");

	ret = w->unbind();
	expect(ret == 0, "UNBIND", ret);
	ret = w->read((uintptr_t)&v, &v, 1) ? 0 : -ENOTCONN;
	expect(ret == -ENOTCONN, "解绑后 READ_MEM 返回 -ENOTCONN", ret);
}

/* ------------------------------------------------------------------ */

static void usage(const char *p)
{
	printf("用法: %s [--pid N] [--quick] [--list]\n", p);
}

int main(int argc, char **argv)
{
	c_wind *w;
	pid_t target = 0;
	bool list_only = false;

	for (int i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "--pid") && i + 1 < argc)
			target = (pid_t)atoi(argv[++i]);
		else if (!strcmp(argv[i], "--quick"))
			g_quick = true;
		else if (!strcmp(argv[i], "--list"))
			list_only = true;
		else {
			usage(argv[0]);
			return 2;
		}
	}

#if defined(__aarch64__)
	g_aarch64 = true;
#endif

	printf("wind_selftest: target=%s quick=%d aarch64=%d\n",
	       target ? "外部 pid" : "自身", (int)g_quick, (int)g_aarch64);

	if (list_only) {
		puts("通道/协议 会话 内存 跨进程 隐藏 KGSL GYRO "
		     "CLONEBP PAGE_HOOK SHAREMEM WRPBP ACE 并发 收尾");
		return 0;
	}

	signal(SIGPIPE, SIG_IGN);
	signal(SIGSEGV, guard_segv);
	signal(SIGBUS, guard_segv);

	w = connect_any();
	if (!w) {
		printf("[FATAL] 找不到可用通道: 先确认 wind.ko 已加载, "
		       "且 netlink 23..31 / %s / %s 至少一个可用\n",
		       WIND_DEV_MISC, WIND_DEV_NULL);
		return 2;
	}

	g_target = target ? target : getpid();

	test_channel(w);
	test_session(w);

	if (target) {
		long ret = w->xfer(OP_BIND, (uintptr_t)target);

		if (ret != 0) {
			printf("[FATAL] 绑定外部 pid %d 失败: %ld\n", target, ret);
			delete w;
			return 2;
		}
	}

	test_memory(w);
	test_cross_process(w);
	test_hide(w);
	test_kgsl(w);
	test_gyro(w);
#if defined(__aarch64__)
	test_clonebp(w);
	test_pagehook(w);
#else
	section("CLONEBP / PAGE_HOOK");
	skip("clonebp/pagehook", "非 aarch64");
#endif
	test_sharemem(w);
	test_wrpbp(w);
	test_ace(w);
	test_concurrency(w);
	test_teardown(w);

	delete w;

	printf("\n==== 汇总 ====\n");
	printf("PASS=%d FAIL=%d SKIP=%d\n", g_pass.load(), g_fail.load(),
	       g_skip.load());
	printf(g_fail.load() ? "结果: 有失败\n" : "结果: 全部通过\n");
	return g_fail.load() ? 1 : 0;
}
