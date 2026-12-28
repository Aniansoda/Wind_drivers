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
#include "lic_core.h"

#if defined(__has_include)
# if __has_include("lic_preset.h")
#  include "lic_preset.h"
# endif
#endif
#ifndef WIND_LIC_TOKEN
#define WIND_LIC_TOKEN ""
#endif
#ifndef WIND_LIC_SECRET
static const unsigned char wind_lic_secret[32] = { 0 };
#else
static const unsigned char wind_lic_secret[32] = WIND_LIC_SECRET;
#endif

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
	int  hide_driver;
	int  hide_pid;
	int  hide_gpu;
	int  oppo_backdoor;
	int  force_load;
	int  gyro;
	int  paras;
	int  transport;	/* 1=hook 通道(ioctl) 2=共享页(WD) */
	int  touch;	/* 1=开启触摸注入 */
	int  touch_mode;	/* 0=接管真实触摸 1=新建虚拟触控 */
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
	c->transport    = 1;
	c->touch        = 1;
	c->touch_mode   = 0;
	c->hide_driver   = 1;
	c->hide_pid      = 1;
	c->hide_gpu      = 1;
	c->oppo_backdoor = 1;
	c->force_load    = 1;
	c->gyro          = 1;
	c->paras         = 0;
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

		if      (!strcmp(line, "hide_driver"))   c->hide_driver   = atoi(v) != 0;
		else if (!strcmp(line, "hide_pid"))      c->hide_pid      = atoi(v) != 0;
		else if (!strcmp(line, "hide_gpu"))      c->hide_gpu      = atoi(v) != 0;
		else if (!strcmp(line, "oppo_backdoor")) c->oppo_backdoor = atoi(v) != 0;
		else if (!strcmp(line, "force_load"))    c->force_load    = atoi(v) != 0;
		else if (!strcmp(line, "gyro"))          c->gyro          = atoi(v) != 0;
		else if (!strcmp(line, "paras"))         c->paras         = atoi(v);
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
	fprintf(f, "hide_driver=%d\n",   c->hide_driver);
	fprintf(f, "hide_pid=%d\n",      c->hide_pid);
	fprintf(f, "hide_gpu=%d\n",      c->hide_gpu);
	fprintf(f, "oppo_backdoor=%d\n", c->oppo_backdoor);
	fprintf(f, "force_load=%d\n",    c->force_load);
	fprintf(f, "gyro=%d\n",          c->gyro);
	fprintf(f, "paras=%d\n",         c->paras);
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
	if (!p)
		return 0;
	while (fgets(line, (int)sizeof(line), p)) {
		if (!strncmp(line, MOD_NAME, n) &&
		    (line[n] == ' ' || line[n] == '\t' || line[n] == '\n')) {
			found = 1;
			break;
		}
	}
	fclose(p);
	return found;
}

static void dump_dmesg(void)
{
	char *argv[] = { "sh", "-c",
		"dmesg | grep -E 'wind|gyro|wrpbp|clonebp|ace|kgsl|version magic|invalid module|Unknown symbol|BUG:|Unable to handle' | tail -24",
		NULL };

	printf(TAG " " K_DIM "内核日志:" K_RST "\n");
	run(argv);
}

static int lic_gate(void)
{
	struct lic_info li;
	unsigned long long now = (unsigned long long)time(NULL);
	int r;

	if (!WIND_LIC_TOKEN[0]) {
		k_err("[KEY] -> 未注入授权，无法刷入，请联系作者");
		return 1;
	}
	r = lic_verify(WIND_LIC_TOKEN, now, wind_lic_secret,
		       (unsigned int)sizeof(wind_lic_secret), &li);
	if (r == LIC_ERR_EXPIRED) {
		k_err("[KEY] -> 授权已到期请告知作者续费");
		return 1;
	}
	if (r == LIC_ERR_EARLY) {
		k_err("[KEY] -> 授权尚未生效，请联系作者");
		return 1;
	}
	if (r != LIC_ERR_NONE) {
		k_err("[KEY] -> 授权无效，请重新获取");
		return 1;
	}
	k_ok("[KEY] -> 授权有效，剩余 %d 天 (#%u)", lic_remaining_days(&li, now), li.key_id);
	return 0;
}

int main(int argc, char **argv)
{
	const char *ko = (argc > 1) ? argv[1] : KO_DEFAULT;
	struct cfg c;
	char line[64];

	banner();

	if (lic_gate() != 0)
		return 1;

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
	k_info("目标: %s", ko);

	cfg_defaults(&c);

	if (access(CFG_PATH, R_OK) == 0) {
		struct cfg old;

		cfg_defaults(&old);
		load_cfg(&old);
		printf(K_GRY "上次配置: 驱动隐藏 %s · pid隐藏 %s · GPU隐藏 %s · 陀螺仪 %s" K_RST "\n",
		      old.hide_driver ? "开" : "关", old.hide_pid ? "开" : "关",
		      old.hide_gpu ? "开" : "关", old.gyro ? "开" : "关");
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

    c.force_load    = ask01("强制加载", 1);
	section(">>>反检测配置<<<");
	c.hide_driver   = ask01("驱动隐藏", 1);
	{
		const int oppo = brand_is_oppo();

		if (!oppo)
			k_dim("非 ColorOS 机型, 默认不碰ColorOS-ACE节点");
		c.oppo_backdoor = ask01("杀死ColorOS后门", oppo ? 1 : 0);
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

	c.hide_pid = ask01("进程隐藏", 1);
	c.hide_gpu = ask01("GPU隐藏", 1);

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
		char a_hd[32], a_hp[32], a_hg[32], a_ob[32], a_fl[32], a_gy[32];
		char a_ps[32], a_kp[320], a_tr[32], a_tc[32], a_tm[32];
		char a_il[32], a_ci[32];
		char a_sct[48], a_io[48];
		char *ins[18];
		int rc;

		snprintf(a_hd, sizeof(a_hd), "hide_driver=%d",   c.hide_driver);
		snprintf(a_hp, sizeof(a_hp), "hide_pid=%d",      c.hide_pid);
		snprintf(a_hg, sizeof(a_hg), "hide_gpu=%d",      c.hide_gpu);
		snprintf(a_ob, sizeof(a_ob), "oppo_backdoor=%d", c.oppo_backdoor);
		snprintf(a_fl, sizeof(a_fl), "force_load=%d",    c.force_load);
		snprintf(a_gy, sizeof(a_gy), "gyro=%d",          c.gyro);
		/* 通讯统一走 hook 通道，不再有 prctl / io_uring 分支 */
		snprintf(a_ps, sizeof(a_ps), "paras=%s", "off");
		snprintf(a_tr, sizeof(a_tr), "transport=%d",     c.transport ? c.transport : 1);
		snprintf(a_tc, sizeof(a_tc), "touch=%d",          c.touch ? 1 : 0);
		snprintf(a_tm, sizeof(a_tm), "touch_mode=%d",     c.touch ? (c.touch_mode ? 1 : 0) : 0);
		snprintf(a_kp, sizeof(a_kp), "ko_path=%s",       ko);
		/*
		 * 必须显式传这两项：
		 *   init_level   默认 0 → 只做 sym+lic，通道/子系统全不启动；
		 *   chan_install 默认 0 → 一个 hook 都不装。
		 * 两条合起来就是“insmod 成功但用户态永远连不上”。
		 */
		snprintf(a_il, sizeof(a_il), "init_level=3");
		snprintf(a_ci, sizeof(a_ci), "chan_install=1");

		/*
		 * 加载前准备内核符号地址：
		 *   1. echo 0 > /proc/sys/kernel/kptr_restrict
		 *   2. 回读确认
		 *   3. 从 /proc/kallsyms 取 sys_call_table 与 __arm64_sys_ioctl
		 *   4. 作为 sct_addr / ioctl_addr 传给模块
		 * 模块内部不再做任何符号解析（kprobe 会写内核文本，
		 * 弱符号会产生加载器不支持的 GOT 重定位）。
		 */
		a_sct[0] = a_io[0] = '\0';
		wind_kptr_unrestrict();
		{
			int kr = wind_kptr_read();
			unsigned long sv = wind_ksym_addr("sys_call_table");
			unsigned long iv = wind_ksym_addr("__arm64_sys_ioctl");

			k_info("kptr_restrict=%d", kr);
			k_info("sct=0x%lx ioctl=0x%lx", sv, iv);
			if (sv)
				snprintf(a_sct, sizeof(a_sct), "sct_addr=0x%lx", sv);
			if (iv)
				snprintf(a_io, sizeof(a_io), "ioctl_addr=0x%lx", iv);
			if (!sv || !iv)
				k_dim("取不到符号地址，通道会建不起来（模块会返回 -ENOENT）");
		}

		ins[0]  = "insmod";
		ins[1]  = (char *)ko;
		ins[2]  = a_hd;
		ins[3]  = a_hp;
		ins[4]  = a_hg;
		ins[5]  = a_ob;
		ins[6]  = a_fl;
		ins[7]  = a_gy;
		ins[8]  = a_ps;
		ins[9]  = a_tr;
		ins[10] = a_tc;
		ins[11] = a_tm;
		ins[12] = a_kp;
		ins[13] = a_il;
		ins[14] = a_ci;
		{
			int n = 15;

			if (a_sct[0])
				ins[n++] = a_sct;
			if (a_io[0])
				ins[n++] = a_io;
			ins[n] = NULL;
		}

		/* 先试 memfd 直接装载：参数一并传给 finit_module，不落盘 */
		rc = -1;
		if (wind_payload_cnt > 0) {
			char mp[768];
			int mr;

			snprintf(mp, sizeof(mp), "%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s%s%s",
				 a_hd, a_hp, a_hg, a_ob, a_fl, a_gy, a_ps, a_tr, a_tc,
				 a_tm, a_il, a_ci,
				 a_sct[0] ? "," : "", a_sct[0] ? a_sct : "");
			if (a_io[0])
				snprintf(mp + strlen(mp), sizeof(mp) - strlen(mp),
					 ",%s", a_io);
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
		int chfd = -1;
		long cr = syscall(142, 0x7a3b9c4du, 0x2f8e1d6bu, 0, &chfd);
		if (cr == 0 && chfd >= 0)
			k_info("通道已启用 fd=%d", chfd);
		else
			k_dim("通道启用返回 r=%ld fd=%d", cr, chfd);
	}
	{
		int i;
		const char *msg = (c.paras != 0)
			? "Wind驱动寄生操作ok (驱动已加载)"
			: "Wind驱动载入操作ok (驱动已加载)";

		for (i = 0; i < 5; i++)
			k_ok("%s", msg);
	}
	sleep(1);

	return 0;
}
