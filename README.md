# Wind Driver — Android ARM64 内核驱动

**中文** | [English](README.en.md) | [日本語](README.ja.md) | [Русский](README.ru.md) | [한국어](README.ko.md)

单模块 `wind.ko`，面向 Android GKI arm64 内核（5.4–6.18）。通讯改为 paradise 风格的匿名 inode fd + ioctl，不再使用 netlink、寄生 syscall 或 sys_call_table 劫持。

---

## 支持范围

| 内核线 | CI 条目 |
|---|---|
| 5.4 | `android12-5.4.147`、`android12-5.4.191-qgki` |
| 5.10 | `android12-5.10.198`、`vivo-5.10.246` |
| 5.15 | `android13-5.15.149`、`vivo-5.15.178` |
| 6.1 | `android14-6.1`、`vivo-6.1.145` |
| 6.6 | `android15-6.6`、`vivo-6.6.89` |
| 6.12 | `android16-6.12.23`、`vivo-6.12.58` |
| 6.18 | `android17-6.18.21` |

- 架构：aarch64 / arm64
- 形态：可加载内核模块，`insmod` 加载、`rmmod` 卸载
- 产物：单文件 `wind.ko`，无依赖模块
- 每个 CI 产物强制开启 `CONFIG_LTO_CLANG` + `CONFIG_CFI_CLANG`，并在上传前检查 `__cfi_` / `__kcfi_` 符号与 `.kcfi_traps` 段
- 零 CRC 路线：清零 `__versions` 版本段，白名单外符号全部运行时解析
- 4.19 内核不支持：缺少 `CONFIG_CFI_CLANG`

---

## 通讯通道

1. 刷入器加载模块后执行：

```c
int fd = -1;
syscall(142, 0x7a3b9c4du, 0x2f8e1d6bu, 0, &fd);
```

2. 内核在 `__arm64_sys_reboot` 上挂 kprobe，识别两个魔数后用 `task_work` 在调用进程安装匿名 inode fd，并把 fd 写回用户指针。
3. 之后所有功能都通过同一条 fd 的 ioctl 调用：

```c
ioctl(fd, cmd, arg);
```

4. 操作码统一为 `_IOWR(0x56, nr, uint64_t)` 风格：

```c
#define WIND_IOC_MAGIC 0x56u
#define WIND_IOCTL(nr) _IOWR(WIND_IOC_MAGIC, (nr), uint64_t)
```

`0x56` 独立于 paradise 使用的 `0x57`，命令号不重复。内核只接受 `_IOC_TYPE(cmd) == 0x56` 的请求。

---

## 操作码

| 分组 | 操作码 |
|---|---|
| 会话 | `OP_BIND` `OP_UNBIND` `OP_SET_MODE` |
| 内存 | `OP_READ_MEM` `OP_WRITE_MEM` `OP_READ_BATCH` `OP_WRITE_BATCH` `OP_MODULE_BASE` `OP_STATS` |
| 隐藏 | `OP_HIDE_FILE` `OP_HIDE_PROCESS` `OP_UNHIDE_ALL` `OP_KGSL_HIDE` `OP_KGSL_HOOK` |
| 共享页 | `OP_MEM_ALLOC` `OP_MEM_FREE` |
| 模块 | `OP_MODULE_HIDE` `OP_MODULE_SHOW` `OP_MODULE_STATE` `OP_DIAG` |
| 触摸 | `OP_TOUCH` `OP_TOUCH_STATUS` `OP_VINPUT_ACTIVE` |
| 陀螺仪 | `OP_GYRO_SETUP` `OP_GYRO_MOTION` `OP_GYRO_GET` `OP_GYRO_DISABLE` `OP_GYRO_SCK_START` `OP_GYRO_SCK_STOP` `OP_GYRO_SCK_CFG` `OP_GYRO_SCK_STAT` |
| UDP / UXN | `OP_UDP_INIT` `OP_UDP_READ` `OP_UDP_STOP` `OP_UXN` |
| 断点 / 页表 | `OP_IPIBP` `OP_PT_ADD` `OP_PT_DEL` `OP_PT_CLEAR` `OP_PT_QUERY` |
| IPI | `OP_IPI_SESSION` `OP_IPI_START` `OP_IPI_STOP` `OP_IPI_STATS` `OP_IPI_READ` `OP_IPI_WRITE` |

完整枚举与结构体定义见 `kernel/comm.h` 和 `user/Wind-对接头文件.h`。

---

## 模块参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `init_level` | `3` | 初始化层级，`3` 为完整初始化；`<0` 为空 init |
| `init_skip` | `0` | 跳过位图：bit0=windcfg、bit1=ipibp、bit2=pt、bit3=ks_api |
| `transport` | `1` | `0`=只解析符号，不建通道 |
| `touch` | `0` | 触摸注入总开关 |
| `touch_mode` | `0` | `0`=接管真实触摸设备，`1`=新建虚拟触控设备 |
| `antirpe_enable` | `1` | AntiRPE 隐藏与反探测总开关 |
| `stealth` | `1` | `0`=可见；`1`=KSU 式隐藏（摘除 sysfs 并擦除参数）；`2`=深度隐藏（额外摘除 module 链表，rmmod 不可用） |
| `sc_guard` | `1` | 反侧信道过滤：`/proc/modules`、`/proc/kallsyms`、kprobes、kmsg、syslog、mountinfo |
| `drm_guard` | `1` | DRM card* 影子 fd 与诱饵帧缓冲 |
| `mem_guard` | `1` | 图形进程 CoW 影子写入层 |
| `lpe_guard` | `1` | `/proc/pmicwd`、`/dev/mem`、`/proc/kcore`、模块加载拦截 |
| `mount_guard` | `1` | mountdata 只读 bind / `-EBUSY` 拦截 |
| `supercall_guard` | `1` | APatch SuperKey / prctl 魔数伪装 |
| `spoof_bootstate` | `1` | 伪装 `/proc/cmdline`、`/proc/bootconfig` 的 BL 状态 |
| `protect_root_probes` | `1` | 对非白名单 root 探测同样启用过滤 |
| `min_app_uid` | `10000` | 普通应用 UID 阈值 |
| `mountdata_mode` | `2` | `0`=审计，`1`=`-EBUSY`，`2`=只读 bind 已净化挂载点 |
| `pmicwd_honeypot` | `0` | 是否创建良性 `/proc/pmicwd` 诱饵 |
| `block_modules` | 空 | 并入内核原生 `module_blacklist`，逗号分隔 |
| `protected_mods` | 空 | 额外隐藏的模块名，逗号分隔 |
| `protected_keywords` | 空 | 额外过滤的日志关键词，逗号分隔 |
| `protected_phys` | 空 | 物理页保护区间 `0xSTART:0xEND,...` |
| `target_comms` | 空 | 重点监控进程名片段，逗号分隔 |
| `allow_comms` | 空 | 受信任进程名片段，逗号分隔 |
| `diag` | 只读 | `/sys/module/wind/parameters/diag`，查看子系统状态 |

---

## 功能概览

- **内存读写**：`READ_MEM` / `WRITE_MEM`，支持 `MODE_FAST` 和 `MODE_SAFE`；`READ_BATCH` / `WRITE_BATCH` 批量跨段读写；`MODULE_BASE` 解析模块基址。
- **AntiRPE 隐藏与反探测**：复用 AntiRPE-ACE-U 的完整隐藏配置：`stealth` 0/1/2、`sc_guard`、`spoof_bootstate`、`protect_root_probes`、`block_modules`、`protected_mods`、`protected_keywords`、`protected_phys`、`target_comms`、`allow_comms`，以及 DRM / 内存 / LPE / mount / SuperCall 防护。
- **共享页**：`MEM_ALLOC` / `MEM_FREE` 在目标进程与调用者之间建立共享物理页。
- **触摸**：接管真实触摸设备或通过虚拟触控设备上报事件。
- **陀螺仪**：通过 uprobe 修改 `libsensorservice.so` 的 SensorEvent 数据；支持 `GYRO_SCK_*` 侧信道配置与状态查询。
- **UDP / UXN**：UDP 抓包与 UXN 页属性和执行控制。
- **断点 / 页表**：`IPIBP` 调试寄存器控制；`PT_*` 双页表断点增删查清。
- **IPI**：向目标线程发送 IPI 采样通用寄存器现场，支持会话、定时采样、统计、读取和写回；采样队列使用环形缓冲。
- **诊断**：`OP_DIAG` 与 `diag` 参数读取运行时状态。

已移除功能：ACE、pagehook、clonebp、ghost、vinput 独立初始化命令、netlink 与寄生通讯、旧 hide_driver/hide_pid/hide_gpu/oppo_backdoor/kgsl 隐藏配置。

---

## 用户态对接

引入 `user/Wind-对接头文件.h`，使用刷入器拿到的 fd：

```cpp
#include "Wind-对接头文件.h"

c_wind w(fd);
w.initialize(pid);
uint64_t val = 0;
w.read(addr, &val, sizeof(val));
w.write(addr, &val, sizeof(val));
```

IPI 示例：

```cpp
w.ipi_session(tid, 256);
w.ipi_start(8333);
wind_ipi_stats st{};
w.ipi_stats(&st);
wind_ipi_fp_regs fr{};
w.ipi_read(&fr);
w.ipi_stop();
```

---

## 构建与刷入

- 驱动：GitHub Actions 运行 `build-wind-ko`，选择目标内核条目，下载 `wind-*.ko` artifact。
- 刷入器：`tools/flasher/jni`，构建产物 `wind_flash`。
- 刷入器加载模块后自动调用 supercall 启用通道，并打印 fd。
- 刷入器不再校验授权，授权不通过也可继续刷入。
- 内嵌载荷可直接通过 memfd 加载，不落盘；也可回退到 `insmod`。

---

## 目录结构

```
kernel/                驱动源码（单一 wind.ko）
  entry.c              模块入口与 ioctl 分发
  windanon.c           paradise 风格匿名 fd 通道
  windipi.c            IPI 采样与读写
  comm.h               ioctl 操作码与公共结构
  ptedbg.c             双页表断点
  gyro.c / gyro_sck.c  陀螺仪与侧信道
  touch.c / vinput.c   触摸注入
  udp.c / uxn.c        UDP 抓包与 UXN
  antirpe/             AntiRPE 隐藏与反探测子系统（策略、sc_guard、stealth、fops 克隆、syscall 分流）
  sharemem.c           共享页
  windlic.c            授权桩（内核不做校验）
  ext/                 ARM64 解码/模拟器与兼容头
user/
  Wind-对接头文件.h    用户态对接头
tools/
  flasher/             刷入器源码
  lic_inject.py        授权注入工具
  mkpayload.py         载荷打包
  selftest_extract.c   自检提取工具
  vivo_url.py          vivo 内核源码链接工具
  zero_versions.py     零 CRC 版本段处理
.github/workflows/     CI 构建
```

---

## 作者

| 项目 | 信息 |
|---|---|
| 作者 | 阿念-川上富江Tomie |
| 致谢 | 小黑 — JiagNight |
| 邮箱 | xuboyuan763@gmail.com |

仅供学习与研究使用。
