#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cstring>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include "Wind-对接头文件.h"

static int g_pass;
static int g_fail;
static FILE *g_log;

static void logline(const char *s)
{
	if (!g_log) return;
	fputs(s, g_log);
	fputc('\n', g_log);
	fflush(g_log);
	fsync(fileno(g_log));
}

static void check(const char *name, bool ok, const char *detail = "")
{
	char line[512];
	snprintf(line, sizeof(line), "%s %-34s %s\n", ok ? "[ OK ]" : "[FAIL]", name, detail);
	printf("%s", line);
	fflush(stdout);
	logline(line);
	if (ok) g_pass++; else g_fail++;
}

static void check_ret(const char *name, long r)
{
	char b[64];
	snprintf(b, sizeof(b), "ret=%ld", r);
	check(name, r == 0, b);
}

int main(int argc, char **argv)
{
	pid_t target = (argc > 1) ? (pid_t)atoi(argv[1]) : getpid();

	g_log = fopen("/sdcard/Download/wind_test.log", "w");
	if (!g_log) g_log = fopen("/data/local/tmp/wind_test.log", "w");
	printf("Wind Driver full feature test\n");
	printf("target pid=%d\n", (int)target);
	{
		char h[128];
		snprintf(h, sizeof(h), "START v3 target=%d", (int)target);
		logline(h);
	}
	logline("STEP channel_open");

	c_wind w;
	if (!w.ok()) {
		printf("[FAIL] channel open failed: need root and wind.ko loaded\n");
		return 2;
	}
	check("wind_channel_open (auto c_wind)", true, "");
	printf("channel fd=%d\n", w.channel_fd());

	logline("STEP bind");
	check("bind target", w.initialize(target), "");
	logline("STEP memory");

	uint64_t rv = 0;
	volatile uint64_t testvar = 0x1122334455667788ULL;
	volatile uint32_t testvar2 = 0x55667788U;

	check_ret("set_fast", w.set_fast());
	check("read self memory", w.read((uintptr_t)&testvar, &rv, sizeof(rv)) && rv == testvar, "");
	check_ret("set_safe", w.set_safe());
	check("safe read self memory", w.read((uintptr_t)&testvar, &rv, sizeof(rv)) && rv == testvar, "");

	uint64_t wv = 0xaabbccddeeff0011ULL;
	check("write self memory", w.write((uintptr_t)&testvar, &wv, sizeof(wv)) && testvar == wv, "");

	uint64_t ba[2]; void *bb[2]; size_t bs[2] = {8, 4};
	uint64_t out1 = 0; uint32_t out2 = 0;
	ba[0] = (uintptr_t)&testvar; bb[0] = &out1;
	ba[1] = (uintptr_t)&testvar2; bb[1] = &out2;
	{
		int rb = w.read_batch(ba, bb, bs, 2);
		char b[64];
		snprintf(b, sizeof(b), "ok=%d/2", rb);
		check("read_batch", rb == 2, b);
	}
	check("read_batch values", out1 == testvar && out2 == testvar2, "");

	uint64_t wb = 0x123456789abcdef0ULL;
	uintptr_t wa[1] = {(uintptr_t)&testvar};
	void *wbv[1] = {&wb};
	size_t ws[1] = {8};
	{
		int wbret = w.write_batch(wa, wbv, ws, 1);
		char b[64];
		snprintf(b, sizeof(b), "ok=%d/1", wbret);
		check("write_batch", wbret == 1, b);
	}
	check("write_batch value", testvar == wb, "");

	logline("STEP stats_diag");
	WIND_MAP_STATS ms;
	memset(&ms, 0, sizeof(ms));
	check_ret("stats", w.stats(&ms));

	char diag[WIND_DIAG_MAX];
	memset(diag, 0, sizeof(diag));
	int dn = w.diag_text(diag, sizeof(diag));
	check("diag_text", dn > 0, dn > 0 ? diag : "");

	uintptr_t libc_base = w.get_module_base("libc.so");
	printf("[INFO] libc.so base=0x%lx\n", (unsigned long)libc_base);

	logline("STEP touch");
	touch_status ts;
	memset(&ts, 0, sizeof(ts));
	check_ret("touch_status", w.touch_status(&ts));
	check_ret("vinput_active query", w.vinput_active());

	gyro_state gs;
	memset(&gs, 0, sizeof(gs));
	check_ret("gyro_get", w.gyro_get(&gs));

	logline("STEP gyro");
	GYRO_SCK_STAT gstat;
	memset(&gstat, 0, sizeof(gstat));
	check_ret("gyro_sck_stat", w.gyro_sck_stat(&gstat));

	logline("STEP udp");
	udp_cap_packet pk[4];
	uint32_t uc = 0; uint64_t ucap = 0, uov = 0;
	if (w.udp_init((int32_t)getpid(), 16, 1500) == 0) {
		check("udp_init", true, "");
		int us = socket(AF_INET, SOCK_DGRAM, 0);
		if (us >= 0) {
			struct sockaddr_in sa;
			socklen_t sl = sizeof(sa);
			memset(&sa, 0, sizeof(sa));
			sa.sin_family = AF_INET;
			sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
			sa.sin_port = 0;
			if (bind(us, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
			    getsockname(us, (struct sockaddr *)&sa, &sl) == 0) {
				const char msg[] = "wind-udp-capture-test";
				sendto(us, msg, sizeof(msg) - 1, 0, (struct sockaddr *)&sa, sl);
				usleep(20000);
			}
			close(us);
		}
		check_ret("udp_read", w.udp_read(pk, 4, &uc, &ucap, &uov));
		char ub[64];
		snprintf(ub, sizeof(ub), "out=%u cap=%llu", uc, (unsigned long long)ucap);
		check("udp captured", ucap > 0, ub);
		check_ret("udp_stop", w.udp_stop());
	} else {
		check("udp_init", false, "init failed");
	}

	logline("STEP uxn");
	uint64_t orig_pte = 0; uint32_t ustate = 0;
	check_ret("uxn query", w.uxn((int32_t)target, UXN_ACTION_QUERY,
				     (uintptr_t)&testvar, &orig_pte, &ustate));

	logline("STEP pt");
	struct c_wind::pt_stat ps[8];
	memset(ps, 0, sizeof(ps));
	int pn = w.pt_query(ps, 8);
	check("pt_query", pn >= 0, "");
	check_ret("pt_clear", w.pt_clear());

	logline("STEP ipi");
	struct wind_ipi_stats ipist;
	memset(&ipist, 0, sizeof(ipist));
	pid_t mytid = (pid_t)syscall(SYS_gettid);
	if (w.ipi_session((uint32_t)mytid, 64) == 0) {
		check("ipi_session", true, "");
		check_ret("ipi_start", w.ipi_start(8333));
		usleep(50000);
		check_ret("ipi_stats", w.ipi_stats(&ipist));
		struct wind_ipi_fp_regs ipifr;
		int ir = w.ipi_read(&ipifr);
		printf("[INFO] ipi att=%llu valid=%llu buffered=%u read=%d\n",
		       (unsigned long long)ipist.attempts,
		       (unsigned long long)ipist.valid,
		       ipist.buffered, ir);
		check_ret("ipi_stop", w.ipi_stop());
	} else {
		check("ipi_session", false, "");
	}

	logline("STEP ipibp");
	ipibp_stat ipbst;
	memset(&ipbst, 0, sizeof(ipbst));
	logline("RUN ipibp_query");
	check_ret("ipibp_query", w.ipibp_query(&ipbst));
	logline("RUN ipibp_disable unused");
	check_ret("ipibp_disable unused", w.ipibp_disable(0));
	logline("RUN ipibp_clear");
	check_ret("ipibp_clear", w.ipibp_clear());

	logline("STEP hide");
	check("hide_file", w.hide_file("/data/local/tmp/wind_test_hidden_file") == 0, "");
	check("hide_process", w.hide_process(target) == 0, "");
	check_ret("unhide_all", w.unhide_all());

	logline("STEP kgsl");
	check("kgsl_hook", w.kgsl_hook() == 0, "");
	check("kgsl_hide", w.kgsl_hide(target) == 0, "");

	logline("STEP share");
	uintptr_t tva = 0; size_t allocsz = 0;
	uintptr_t cva = w.share_alloc(4096, PROT_READ | PROT_WRITE, &tva, &allocsz);
	printf("[INFO] share_alloc caller=0x%lx target=0x%lx size=%zu\n",
	       (unsigned long)cva, (unsigned long)tva, allocsz);
	if (cva) {
		*(volatile uint64_t *)cva = 0xfeedfacecafebeefULL;
		check("share_alloc", true, "");
		check_ret("share_free", w.share_free(tva));
	} else {
		check("share_alloc", false, "");
	}

	logline("STEP module");
	int mstate = w.module_state();
	printf("[INFO] AntiRPE stealth mode=%d, module_show ret=%d\n", mstate, w.module_show());

	logline("STEP frame_snap");
	uint64_t fv = 0;
	w.frame_begin();
	bool fr = w.frame_read((uintptr_t)&testvar, fv);
	check("frame_read", fr && fv == testvar, "");
	w.snap_start((uintptr_t)&testvar, 60);
	usleep(20000);
	w.snap_stop();
	check("snapshot", w.snap_u64() == testvar, "");

	check_ret("unbind", w.unbind());

	printf("\nResult: %d passed, %d failed\n", g_pass, g_fail);
	return g_fail ? 1 : 0;
}
