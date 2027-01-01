#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <time.h>
#include <sys/syscall.h>

#include "loader.h"
#include "payload.h"

#define CFG_PATH       "/data/local/tmp/wind.cfg"
#define KO_DEFAULT     "/data/local/tmp/wind.ko"
#define MOD_NAME       "wind"

#define K_RST "\033[0m"
#define K_BLD "\033[1m"
#define K_DIM "\033[2m"
#define K_CYA "\033[36m"
#define K_GRN "\033[32m"
#define K_YEL "\033[33m"
#define K_RED "\033[31m"
#define K_MAG "\033[35m"
#define K_BLU "\033[34m"
#define K_CYN "\033[96m"
#define K_WHT "\033[97m"
#define K_GRY "\033[90m"
#define K_BGCYA "\033[46m"
#define K_BGBLU "\033[44m"
#define K_UND "\033[4m"

#define TAG K_CYA "[+]" K_RST

static void banner(void)
{
    fputs(K_MAG "<<<Welcome to Wind Ver.32.1 load Driver>>>" K_RST, stdout);
	fputs(K_CYA K_BLD
	      "\n"
	      "██╗    ██╗██╗███╗   ██╗██████╗ \n"
	      "██║    ██║██║████╗  ██║██╔══██╗\n"
	      "██║ █╗ ██║██║██╔██╗ ██║██║  ██║\n"
	      "██║███╗██║██║██║╚██╗██║██║  ██║\n"
	      "╚███╔███╔╝██║██║ ╚████║██████╔╝\n"
	      " ╚══╝╚══╝ ╚═╝╚═╝  ╚═══╝╚═════╝ \n"
	      K_RST, stdout);
	fputs(K_MAG "<<<Welcome to @Winddrivers || Maintenance Tomie>>>" K_RST "\n\n", stdout);
	fflush(stdout);
}

static void klog(const char *color, const char *fmt, ...)
{
	va_list ap;

	fputs(TAG " ", stdout);
	fputs(color, stdout);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	fputs(K_RST "\n", stdout);
	fflush(stdout);
}

#define k_ok(...)   klog(K_GRN, __VA_ARGS__)

static void section(const char *title)
{
	printf("\n" K_BLD "%s" K_RST "\n", title);
	fflush(stdout);
}
#define k_info(...) klog(K_CYA, __VA_ARGS__)
#define k_warn(...) klog(K_YEL, __VA_ARGS__)
#define k_err(...)  klog(K_RED, __VA_ARGS__)
#define k_dim(...)  klog(K_DIM, __VA_ARGS__)

struct cfg {
	int  antirpe;
	int  stealth;
	int  hide_pid;
	int  oppo_backdoor;
	int  guards;
	int  sc_guard;
	int  spoof_bootstate;
	int  protect_root_probes;
	int  gyro;
	int  transport;
	int  touch;
	int  touch_mode;
};

static int brand_is_oppo(void)
{
	FILE *pf = popen("getprop ro.product.brand 2>/dev/null; "
			 "getprop ro.product.manufacturer 2>/dev/null", "r");
	char b[256] = {0};
	int hit = 0;

	if (!pf)
		return 0;
	while (fgets(b, sizeof(b), pf)) {
		if (strcasestr(b, "oppo") || strcasestr(b, "oneplus") ||
		    strcasestr(b, "oplus") || strcasestr(b, "realme")) {
			hit = 1;
			break;
		}
	}
	pclose(pf);
	return hit;
}

static void cfg_defaults(struct cfg *c)
{
	memset(c, 0, sizeof(*c));
	c->transport           = 1;
	c->touch               = 1;
	c->touch_mode          = 0;
	c->antirpe             = 1;
	c->stealth             = 1;
	c->hide_pid            = 1;
	c->oppo_backdoor       = 1;
	c->guards              = 1;
	c->sc_guard            = 1;
	c->spoof_bootstate     = 1;
	c->protect_root_probes = 1;
	c->gyro                = 1;
}

static int read_line(char *buf, size_t cap)
{
	size_t n;

	if (!fgets(buf, (int)cap, stdin))
		return -1;
	n = strlen(buf);
	while (n && (buf[n - 1] == '\n' || buf[n - 1] == '\r' ||
		     buf[n - 1] == ' ' || buf[n - 1] == '\t'))
		buf[--n] = 0;
	return 0;
}

static int ask01(const char *title, int def)
{
	char line[32];
	int v;

	printf(TAG " " K_YEL "%s" K_RST " " K_DIM "是否开启 [0-关/1-开] 默认:%d：" K_RST,
	       title, def);
	fflush(stdout);
	if (read_line(line, sizeof(line)) < 0)
		return def;
	if (!line[0])
		return def;
	v = atoi(line);
	return (v == 0 || v == 1) ? v : def;
}

static int ask_yn(const char *title, int def)
{
	char line[32];

	printf(TAG " " K_YEL "%s" K_RST " " K_DIM "[1-是/2-否] 默认:%d：" K_RST,
	       title, def);
	fflush(stdout);
	if (read_line(line, sizeof(line)) != 0 || !line[0])
		return def;
	return line[0] == '1';
}

static void load_cfg(struct cfg *c)
{
	FILE *f = fopen(CFG_PATH, "r");
	char line[256];

	if (!f)
		return;
	while (fgets(line, (int)sizeof(line), f)) {
		char *eq = strchr(line, '=');
		char *v;
		size_t n;

		if (!eq)
			continue;
		*eq = 0;
		v = eq + 1;
		n = strlen(v);
		while (n && (v[n - 1] == '\n' || v[n - 1] == '\r'))
			v[--n] = 0;

		if      (!strcmp(line, "antirpe"))             c->antirpe             = atoi(v) != 0;
		else if (!strcmp(line, "stealth"))             c->stealth             = atoi(v);
		else if (!strcmp(line, "guards"))              c->guards              = atoi(v) != 0;
		else if (!strcmp(line, "hide_pid"))            c->hide_pid            = atoi(v) != 0;
		else if (!strcmp(line, "oppo_backdoor"))       c->oppo_backdoor       = atoi(v) != 0;
		else if (!strcmp(line, "sc_guard"))            c->sc_guard            = atoi(v) != 0;
		else if (!strcmp(line, "spoof_bootstate"))     c->spoof_bootstate     = atoi(v) != 0;
		else if (!strcmp(line, "protect_root_probes")) c->protect_root_probes = atoi(v) != 0;
		else if (!strcmp(line, "gyro"))                c->gyro                = atoi(v) != 0;
		}
	fclose(f);
}

static void save_cfg(const struct cfg *c)
{
	FILE *f = fopen(CFG_PATH, "w");

	if (!f) {
		k_err("写 %s 失败: %s", CFG_PATH, strerror(errno));
		return;
	}
	fprintf(f, "antirpe=%d\n",             c->antirpe);
	fprintf(f, "stealth=%d\n",             c->stealth);
	fprintf(f, "guards=%d\n",              c->guards);
	fprintf(f, "hide_pid=%d\n",            c->hide_pid);
	fprintf(f, "oppo_backdoor=%d\n",       c->oppo_backdoor);
	fprintf(f, "sc_guard=%d\n",            c->sc_guard);
	fprintf(f, "spoof_bootstate=%d\n",     c->spoof_bootstate);
	fprintf(f, "protect_root_probes=%d\n", c->protect_root_probes);
	fprintf(f, "gyro=%d\n",                c->gyro);
	fclose(f);
	putchar('\n');
	fflush(stdout);
}

static int run(char *const argv[])
{
	pid_t pid;
	int st;

	pid = fork();
	if (pid < 0) {
		k_err("fork 失败: %s", strerror(errno));
		return -1;
	}
	if (pid == 0) {
		execvp(argv[0], argv);
		_exit(127);
	}
	if (waitpid(pid, &st, 0) < 0)
		return -1;
	if (!WIFEXITED(st))
		return -1;
	return WEXITSTATUS(st);
}

static int module_loaded(void)
{
	FILE *p;
	char line[256];
	int found = 0;
	size_t n = strlen(MOD_NAME);

	if (access("/sys/module/" MOD_NAME, F_OK) == 0)
		return 1;

	p = fopen("/proc/modules", "r");
	if (p) {
		while (fgets(line, (int)sizeof(line), p)) {
			if (!strncmp(line, MOD_NAME, n) &&
			    (line[n] == ' ' || line[n] == '\t' || line[n] == '\n')) {
				found = 1;
				break;
			}
		}
		fclose(p);
	}
	if (found)
		return 1;

	/* Stealth may hide /sys/module/wind and /proc/modules; probe channel directly. */
	{
		int fd = -1;
		long r = syscall(142, 0x7a3b9c4du, 0x2f8e1d6bu, 0, &fd);
		(void)r;
		if (fd >= 0) {
			close(fd);
			return 1;
		}
	}
	return 0;
}

static void dump_dmesg(void)
{
	char *argv[] = { "sh", "-c",
		"dmesg | grep -E 'wind|gyro|kgsl|version magic|invalid module|Unknown symbol|BUG:|Unable to handle' | tail -24",
		NULL };

	printf(TAG " " K_DIM "内核日志:" K_RST "\n");
	run(argv);
}

int main(int argc, char **argv)
{
	const char *ko = (argc > 1) ? argv[1] : KO_DEFAULT;
	struct cfg c;
	char line[64];
	int used_last = 0;

	banner();

	if (getuid() != 0) {
		char self[512];
		char cmd[1024];
		ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);

		if (n <= 0) {
			k_err("取自身路径失败, 请用 su 执行");
			return 1;
		}
		self[n] = 0;
		snprintf(cmd, sizeof(cmd), "%s %s", self, ko);
		k_warn("需要 root, 尝试 su");
		execlp("su", "su", "-c", cmd, (char *)NULL);
		k_err("su 不可用");
		return 1;
	}

	if (argc <= 1 && wind_payload_cnt > 0) {
		int prc = wind_payload_extract(ko);

		if (prc != WPE_OK && prc != WPE_NO_PAYLOAD)
			k_warn("内嵌载荷没解出来 rc=%d, 试现成文件", prc);
	}

	if (access(ko, R_OK) != 0) {
		k_err("找不到 %s (%s)", ko, strerror(errno));
		return 1;
	}
	cfg_defaults(&c);

	if (access(CFG_PATH, R_OK) == 0) {
		struct cfg old;

		cfg_defaults(&old);
		load_cfg(&old);
		printf(K_GRY "上次配置: AntiRPE %s/%d · 进程隐藏 %s · 后门隐藏 %s · 陀螺仪 %s" K_RST "\n",
		      old.antirpe ? "开" : "关", old.stealth,
		      old.hide_pid ? "开" : "关", old.oppo_backdoor ? "开" : "关",
		      old.gyro ? "开" : "关");
		if (!old.gyro)
			k_warn("上次陀螺仪控制是关闭的; 关掉它自瞄就没有改写通道了");
		printf(TAG " " K_YEL "使用上次配置" K_RST " " K_DIM "[1-是/2-否]：" K_RST);
		fflush(stdout);
		if (read_line(line, sizeof(line)) == 0 && line[0] != '2') {
			c = old;
			if (!c.gyro) {
				k_warn("陀螺仪控制当前是 [关] —— 自瞄不会有任何效果");
				c.gyro = ask01("陀螺仪控制", 1);
			}
			used_last = 1;
			goto do_load;
		}
	}

	section(">>>驱动加载<<<");
	printf(TAG " " K_YEL "是否为 VIVO/iQOO 机型" K_RST " " K_DIM "[1-是/2-否]：" K_RST);
	fflush(stdout);
	{
		int is_vivo = 0;

		if (read_line(line, sizeof(line)) == 0 && line[0] != '2')
			is_vivo = 1;
		wind_payload_set_family(is_vivo ? "vivo" : "");
		if (is_vivo)
			k_dim("将刷入 VIVO/iQOO 专用驱动");
		else
			k_dim("将刷入通用驱动");
	}

	c.transport = 1;

	section(">>>AntiRPE 隐藏配置<<<");
	c.antirpe = ask01("开启 AntiRPE 隐藏与反探测", 1);
	if (c.antirpe) {
		printf(TAG " " K_YEL "隐藏等级" K_RST " " K_DIM "[0-可见 1-KSU式隐藏 2-深度摘链且不可rmmod] 默认:1：" K_RST);
		fflush(stdout);
		if (read_line(line, sizeof(line)) == 0 && line[0]) {
			int v = atoi(line);
			c.stealth = (v >= 0 && v <= 2) ? v : 1;
		} else {
			c.stealth = 1;
		}
		if (c.stealth == 2)
			k_warn("stealth=2 会摘除模块链表, 之后 rmmod 将不可用");
		c.guards              = ask01("开启 DRM/内存/LPE/挂载/SuperCall 防护", 1);
		c.sc_guard            = ask01("反侧信道过滤 modules/kallsyms/kprobes/kmsg", 1);
		c.spoof_bootstate     = ask01("伪装 Bootloader 解锁状态", 1);
		c.protect_root_probes = ask01("对 root 探测同样过滤", 1);
	}

	section(">>>进程与后门隐藏<<<");
	c.hide_pid = ask01("进程隐藏", 1);
	{
		const int oppo = brand_is_oppo();

		if (!oppo)
			k_dim("非 ColorOS 机型, 默认不碰 ColorOS 后门节点");
		c.oppo_backdoor = ask01("杀死 ColorOS 后门", oppo ? 1 : 0);
	}

	section(">>>游戏检测功能<<<");
	c.gyro     = ask01("陀螺仪控制", 1);

	section(">>>触摸注入<<<");
	c.touch = ask01("开启触摸注入", 1);
	if (c.touch) {
		printf("%s(0) %s(1)\n",
		       "接管真实触摸设备", "新建虚拟触控设备");
		printf(TAG " " K_YEL "触摸方式" K_RST " " K_DIM "[0-1] 默认:0：" K_RST);
		fflush(stdout);
		if (read_line(line, sizeof(line)) == 0 && line[0]) {
			int v = atoi(line);

			c.touch_mode = (v == 1) ? 1 : 0;
		} else {
			c.touch_mode = 0;
		}
		if (c.touch_mode == 0)
			k_dim("接管：hook 真实触摸设备读取，替换事件");
		else
			k_dim("新建：自建虚拟触控设备上报");
	}

	save_cfg(&c);

do_load:
	if (module_loaded()) {
		k_warn("检测到 %s 已刷入过", MOD_NAME);
		if (!ask_yn("要卸载后重装吗", 1)) {
			k_info("保留现有模块, 本次不卸载也不重复加载");
			return 0;
		}

		{
			char *rm[] = { "rmmod", MOD_NAME, NULL };
			int i;

			printf("\n");
			if (run(rm) != 0) {
				k_err("卸载失败 (模块还在被调用 / 设备忙)");
				if (!ask_yn("仍然继续加载新模块", 0)) {
					k_dim("已中止");
					return 0;
				}
			} else {
				for (i = 0; i < 30 && module_loaded(); i++)
					usleep(100000);
				if (module_loaded()) {
					k_err("%s 仍在内核里, 旧模块可能没卸干净", MOD_NAME);
					if (!ask_yn("仍然继续加载新模块", 0)) {
						k_dim("已中止");
						return 0;
					}
				}
			}
		}
	}

	{
		char a_ae[32], a_st[32], a_sc[32], a_sb[32], a_pr[32];
		char a_dg[32], a_mg[32], a_lg[32], a_mog[32], a_sg[32];
		char a_hp[32], a_ob[32];
		char a_tr[32], a_tc[32], a_tm[32], a_il[32];
		char *ins[20];
		int rc;

		snprintf(a_ae, sizeof(a_ae), "antirpe_enable=%d",     c.antirpe ? 1 : 0);
		snprintf(a_st, sizeof(a_st), "stealth=%d",             c.antirpe ? c.stealth : 0);
		snprintf(a_sc, sizeof(a_sc), "sc_guard=%d",            c.antirpe ? (c.sc_guard ? 1 : 0) : 0);
		snprintf(a_sb, sizeof(a_sb), "spoof_bootstate=%d",     c.antirpe ? (c.spoof_bootstate ? 1 : 0) : 0);
		snprintf(a_pr, sizeof(a_pr), "protect_root_probes=%d", c.antirpe ? (c.protect_root_probes ? 1 : 0) : 0);
		snprintf(a_dg, sizeof(a_dg), "drm_guard=%d",           c.antirpe ? (c.guards ? 1 : 0) : 0);
		snprintf(a_mg, sizeof(a_mg), "mem_guard=%d",           c.antirpe ? (c.guards ? 1 : 0) : 0);
		snprintf(a_lg, sizeof(a_lg), "lpe_guard=%d",           c.antirpe ? (c.guards ? 1 : 0) : 0);
		snprintf(a_mog, sizeof(a_mog), "mount_guard=%d",       c.antirpe ? (c.guards ? 1 : 0) : 0);
		snprintf(a_sg, sizeof(a_sg), "supercall_guard=%d",     c.antirpe ? (c.guards ? 1 : 0) : 0);
		snprintf(a_hp, sizeof(a_hp), "hide_pid=%d",             c.hide_pid ? 1 : 0);
		snprintf(a_ob, sizeof(a_ob), "oppo_backdoor=%d",        c.oppo_backdoor ? 1 : 0);
		snprintf(a_tr, sizeof(a_tr), "transport=%d",           c.transport ? c.transport : 1);
		snprintf(a_tc, sizeof(a_tc), "touch=%d",               c.touch ? 1 : 0);
		snprintf(a_tm, sizeof(a_tm), "touch_mode=%d",          c.touch ? (c.touch_mode ? 1 : 0) : 0);
		snprintf(a_il, sizeof(a_il), "init_level=3");

		ins[0]  = "insmod";
		ins[1]  = (char *)ko;
		ins[2]  = a_tr;
		ins[3]  = a_tc;
		ins[4]  = a_tm;
		ins[5]  = a_il;
		ins[6]  = a_ae;
		ins[7]  = a_st;
		ins[8]  = a_sc;
		ins[9]  = a_sb;
		ins[10] = a_pr;
		ins[11] = a_dg;
		ins[12] = a_mg;
		ins[13] = a_lg;
		ins[14] = a_mog;
		ins[15] = a_sg;
		ins[16] = a_hp;
		ins[17] = a_ob;
		ins[18] = NULL;

		 
		rc = -1;
		if (wind_payload_cnt > 0) {
			char mp[768];
			int mr;

			snprintf(mp, sizeof(mp),
				 "%s %s %s %s %s %s %s %s %s %s %s %s %s %s %s %s",
				 a_tr, a_tc, a_tm, a_il, a_ae, a_st, a_sc, a_sb,
				 a_pr, a_dg, a_mg, a_lg, a_mog, a_sg, a_hp, a_ob);
			mr = wind_payload_load_mem(mp);
			if (mr == WPE_OK) {
				k_info("已通过 memfd 直接装载（未落盘）");
				rc = 0;
			} else {
				k_dim("memfd 加载不可用 rc=%d, 回退 insmod", mr);
			}
		}
		if (rc != 0)
			rc = run(ins);
		if (rc != 0) {
			k_err("刷入失败 rc=%d, 下面看内核原因", rc);
			dump_dmesg();
			return rc;
		}
	}

	{
		FILE *fp = fopen("/sys/module/wind/parameters/chan_stage", "r");
		if (fp) {
			char st[64] = {0};

			if (fgets(st, sizeof(st), fp))
				k_info("chan_stage=%s", st);
			fclose(fp);
		}
	}
	{
		int chfd = -1;
		long cr = syscall(142, 0x7a3b9c4du, 0x2f8e1d6bu, 0, &chfd);
		if (chfd >= 0)
			k_info("通道已启用 fd=%d (syscall=%ld)", chfd, cr);
		else {
			k_dim("通道启用失败 syscall=%ld fd=%d", cr, chfd);
			dump_dmesg();
		}
	}
	{
		int i;

		if (used_last)
			printf("\n");
		for (i = 0; i < 5; i++)
			k_ok("Wind驱动载入操作ok (驱动已加载)");
	}
	sleep(1);

	return 0;
}
