# Wind Driver — Android ARM64 内核驱动

**中文** | [English](README.en.md) | [日本語](README.ja.md) | [Русский](README.ru.md) | [한국어](README.ko.md)

Android / Linux ARM64 内核态内存读写与调试框架。
单模块 `wind.ko`，十六个子系统，一套操作码，netlink 主通道 + 四条寄生通讯。
零 CRC 路线，白名单外符号全部运行时解析。

---

## 作者与联系方式

| 项目 | 信息 |
|---|---|
| 作者 | 阿念-川上富江Tomie |
| 致谢 | 小黑 — JiagNight |
| 联系邮箱 | xuboyuan763@gmail.com |
| 问题反馈 | 提 issue，附内核版本、机型、`dmesg` 尾部 200 行 |

本项目开源仅供学习交流，请勿商用或用于非法用途。

---

## 支持范围

| 内核线 | CI 条目 | 状态 | CFI |
|---|---|---|---|
| 5.4 | `android12-5.4.147` · `android12-5.4.190-qgki` | 已适配，零 CRC 路线 | ✅ 带 CFI |
| 5.10 | `android12-5.10.252` · `vivo-5.10.246` | 已适配，零 CRC 路线 | ✅ 带 CFI |
| 5.15 | `android13-5.15.167` · `vivo-5.15.178` | 已适配，零 CRC 路线 | ✅ 带 CFI |
| 6.1 | `android14-6.1` · `vivo-6.1.145` | 已适配，零 CRC 路线 | ✅ 带 CFI |
| 6.6 | `android15-6.6.66` · `vivo-6.6.89` | 真机回归过，零 CRC 路线 | ✅ 带 CFI |
| 6.12 | `android16-6.12.23` · `vivo-6.12.58` | 真机 config 对齐，零 CRC 路线 | ✅ 带 CFI |
| 6.18 | `android17-6.18.21` | 已适配，零 CRC 路线 | ✅ 带 CFI |

- 架构：aarch64 / arm64
- 形态：可加载内核模块，`insmod` 加载、`rmmod` 卸载
- 产物：单文件 `wind.ko`，无依赖模块
- **产物一律带 CFI**：CI 对每个条目硬开 `CONFIG_LTO_CLANG` + `CONFIG_CFI_CLANG`
  （开不出来直接失败），上传前再逐个 `.ko` 检查 `__cfi_`/`__kcfi_` 符号与
  `.kcfi_traps` 段，缺一即构建失败。
- 4.19 内核不在支持范围：4.19 没有 `CONFIG_CFI_CLANG`，做不出带 CFI 的产物。
- 授权校验只在刷入器（`tools/flasher`）里做；`wind.ko` 不校验授权串与有效期，加载即用。

---

## 快速开始

```bash
# 1 编译：GitHub Actions → build-wind-ko → 选目标内核 → 下载 artifact

# 2 加载
su
insmod wind.ko paras=netd        # 通讯方式见下，可选

# 3 看诊断
cat /sys/module/wind/parameters/diag

# 4 卸载
rmmod wind
```

加载后 `dmesg | grep wind` 应能看到符号解析结果与通道建立日志。

---

## 通讯通道

两条主路径，共用同一分发入口 `wind_dispatch_ioctl`：

### 1. netlink（默认）

注册私有 `AF_NETLINK` 协议号，用户态 `socket(AF_NETLINK, SOCK_RAW, unit)` 发 `WIND_NL_MSG`。
无设备节点，不写任何内核对象。默认协议号 29（`insmod wind.ko nl_unit=N` 可换号）。

### 2. 寄生通讯（可选，`paras=` 参数）

不新建任何 socket/协议号/设备节点，在系统既有 syscall 上识别魔数载荷：

| `paras` | 载体 syscall | 说明 |
|---|---|---|
| `off`（默认） | — | 只走 netlink |
| `zygote` | `process_vm_readv` / `process_vm_writev` | 仅调试/注入工具会用，误伤率最低 |
| `netd` | `sendto` / `recvfrom` | 混在 DNS/UDP 流量里 |
| `uring` | `io_uring_enter` argp | 零额外 syscall；需 `CONFIG_IO_URING` |

载荷 24 字节：`magic(4) | seq(4) | op(4) | arg(8) | sum(4)`，魔数拆成 4 个独立宏，
`sum` 做混合校验。长度/指针异常一律原样放行，不影响调用者。

`uring` 依赖内核开 `CONFIG_IO_URING`（Android GKI 常关，或 `kernel.io_uring_disabled` 运行时禁用）；
挂不上会自动回退 netlink。

---

## 模块参数

| 参数 | 类型 | 默认 | 作用 |
|---|---|---|---|
| `transport` | int | 1 | `1`=netlink，`0`=off（仅符号解析，不建通道） |
| `paras` | string | off | `off` / `zygote` / `netd` / `uring` / `all` |
| `diag` | 只读 | — | 读 `/sys/module/wind/parameters/diag`，含 clonebp/pagehook/sharemem/hide/paras 状态 |
| `modhide` | int | 2 | `0`=不隐藏 `1`=只摘 module 链表 `2`=摘链表+摘 sysfs |

```bash
insmod wind.ko                       # netlink 单通道
insmod wind.ko paras=netd            # netlink + netd 寄生
insmod wind.ko paras=uring           # netlink + io_uring 寄生
insmod wind.ko transport=0           # 只解析符号，用于排查
```

---

## 操作码总表

高 16 位固定 `0x574E`，低 16 位为序号：

| 组 | 操作码 |
|---|---|
| 会话 | `OP_BIND(0x01)` `OP_UNBIND(0x02)` |
| 内存 | `OP_READ_MEM(0x03)` `OP_WRITE_MEM(0x04)` `OP_READ_BATCH(0x05)` `OP_WRITE_BATCH(0x06)` `OP_SET_MODE(0x07)` `OP_MODULE_BASE(0x08)` `OP_STATS(0x33)` |
| 隐藏 | `OP_HIDE_FILE(0x09)` `OP_HIDE_PROCESS(0x0A)` `OP_UNHIDE_ALL(0x0B)` |
| KGSL | `OP_KGSL_HIDE(0x0E)` `OP_KGSL_HOOK(0x0F)` |
| 陀螺仪（uprobe） | `OP_KSGYRO_SETUP(0x73)` `OP_KSGYRO_MOTION(0x74)` `OP_KSGYRO_GET(0x75)` `OP_KSGYRO_DISABLE(0x76)` |
| 克隆页断点 | `OP_CLONEBP_SET(0x40)` `OP_CLONEBP_REMOVE(0x41)` `OP_CLONEBP_GET_CONFIG(0x42)` `OP_CLONEBP_GET_RECORDS(0x43)` `OP_CLONEBP_SET_RECORD(0x44)` `OP_CLONEBP_CLEAR_RECORDS(0x45)` `OP_CLONEBP_REFRESH(0x46)` `OP_CLONEBP_TIMING(0x47)` |
| ACE 伪装 | `OP_ACE_SET(0x50)` `OP_ACE_QUERY(0x51)` |
| 页 hook | `OP_PAGE_HOOK(0x57)` `OP_HOOK_VIEW(0x58)` `OP_PAGEHOOK_STAT(0x59)` |
| 共享页 | `OP_MEM_ALLOC(0x5A)` `OP_MEM_FREE(0x5B)` |
| 模块自隐藏 | `OP_MODULE_HIDE(0x60)` `OP_MODULE_SHOW(0x61)` `OP_MODULE_STATE(0x62)` |

白名单外的 op 一律丢弃不回包，避免意外输入被 dispatch 深解引用。

---

## 功能详解

### 内存读写
- `MODE_FAST(0)`：直读直写，吞吐最高（实测 2.7 GB/s+）。
- `MODE_SAFE(1)`：维护缓存一致性，读前 invalidate、写后 clean，数据视角更准确。
- 批量读写 `READ_BATCH` / `WRITE_BATCH`：一次跨多段地址。
- `MODULE_BASE`：解析目标进程内任意已加载模块（so/ko）的基址。

### 隐藏（getdents64）
- `HIDE_FILE`：按文件名隐藏目录项。
- `HIDE_PROCESS`：按 PID 隐藏进程目录项。
- 三符号注册（`__arm64_sys_getdents64` / `ksys_getdents64` / `__se_sys_getdents64`），谁触发谁工作。

### 陀螺仪（libsensorservice uprobe）
- 在 `libsensorservice.so` 的 `onSensorEvent` 返回到用户态的位置挂 uprobe，
  直接把 SensorEvent 里的 X/Y 角速度改掉，不碰断点/寄存器。
- `SETUP` 传 `convert_offset`（SensorEvent 数据偏移）和 `sensor_api`（0=AIDL 1=HIDL）；
  `MOTION` 传要叠加的 X/Y（float 位模式）；`GET` 读命中状态；`DISABLE` 摘钩子。

### 克隆页断点 / 页 hook
- CLONEBP：复制物理页做影子页，取指命中即 BRK 拦截改写寄存器。
- PAGE_HOOK：同 VA 双物理页，执行走影子页（补丁）、读取走原始页。

### 跨进程共享物理页
- `OP_MEM_ALLOC`：目标进程与调用者映射同一批物理页，零拷贝传递数据。

### 模块自隐藏
- `OP_MODULE_HIDE`：`list_del(&THIS_MODULE->list)` + `kobject_del(&mkobj.kobj)`。
  前者让 `lsmod`、`/proc/modules`、`/proc/kallsyms` 的模块符号遍历同时看不到
  本模块；后者让 `/sys/module/wind` 目录消失。
- 摘链表前校验 `THIS_MODULE->list` 的 next/prev 均为内核指针且非自环，
  不符就放弃，避免 `struct module` 布局差异写坏相邻内存。
- 摘链后 `rmmod` 找不到模块，必须先 `OP_MODULE_SHOW` 恢复（用内核自己的
  `modules` 链表头重新 `list_add`，不依赖摘除时保存的指针）。
- 由 `windcfg` 的 `hide_driver` 开关控制，在 netlink 通道建好之后才执行
  ——否则隐藏后没有任何用户态入口可以调 `OP_MODULE_SHOW`。

### ACE 反检测伪装
- `OP_ACE_SET` / `OP_ACE_QUERY`：统一开关/查询伪装特性，含完整包名读取（`argv[0]`）。

---

## 符号策略：零 CRC + 运行时解析

### 零 CRC
编译后把 `__versions` / `__version_ext_crcs` / `__version_ext_names` 三段长度清零，
`check_version()` 因此跳过符号 CRC 比对。**只省符号 CRC，不省 vermagic 尾巴**——
尾巴（`SMP preempt mod_unload modversions aarch64`）仍需与目标内核一致。

### 运行时符号解析
GKI 冻结 KMI，白名单外的符号直接引用会 `Unknown symbol (err -2)`。
统一改走 `sym.c`：`register_kprobe`（白名单内）按符号名取地址，编译期不产生 CRC 引用。
解析失败的符号在 dmesg 打 `未解析到`，对应能力降级但不影响加载。

### 兼容层
`compat.h` 一处收口，5.10 → 6.18 一份源码：
`mmap_lock` 重命名、`kmap_local_page` 元数、maple tree VMA 迭代、`PTE_ADDR_MASK` 四级收敛、
物理地址进 PTE 按位拼接、6.10 删 `linux/version.h` 等。

---

## 用户态对接

| 文件 | 作用 |
|---|---|
| `user/Wind-对接头文件.h` | `c_wind` 类，含全部能力：读写 / 批量 / 隐藏 / kgsl / 陀螺仪 / 断点 / ACE / 页 hook / 共享页 / 寄生通讯 |

```cpp
#include "Wind-对接头文件.h"

c_wind d(target_pid);                     // 默认 netlink unit 29
int v = d.read<int>(base + 0x10);
d.write<int>(base + 0x10, 123);


// 模块自隐藏 / 恢复
d.module_hide();                 // lsmod / /sys/module 都看不到了
d.module_state();                // 2 = 链表+sysfs 都已摘
d.module_show();                 // rmmod 前必须先恢复

// 寄生通讯（按内核 paras 模式自动选通道）
WIND_MAP_STATS st;
d.xfer_paras(OP_STATS, (uintptr_t)&st);   // 自动走 zygote/netd/uring，未开回落 netlink
```

---

## 编译

### GitHub Actions（推荐）
`Actions → build-wind-ko → Run workflow → 选内核 → 下载 artifact`。
矩阵十三行，全部走零 CRC 路线，且全部强制带 CFI。

### 本地交叉编译
```bash
export ARCH=arm64
export CROSS_COMPILE=aarch64-linux-gnu-
export LLVM=1 LLVM_IAS=1
make -j"$(nproc)" M=kernel modules                   # 精简版：不带完整模拟器
make -j"$(nproc)" M=kernel modules WIND_FULL_EMU=1   # 完整版：带 ARM64 解码器/模拟器
```

工具链要求 clang 14+，或 aarch64-linux-gnu-gcc。内核用 `-mgeneral-regs-only` 编译，
裸汇编里的 FP/SIMD 必须写成 `.inst`，或者编 `WIND_FULL_EMU=1` 由构建脚本处理。

`WIND_FULL_EMU=1` 时 `kernel/Makefile` 会：

- 把架构基线抬到 `-march=armv8.5-a`；
- 用 `-Xclang -target-feature` 逐项打开 `+fullfp16` / `+fp16fml` / `+dotprod` /
  `+i8mm` / `+bf16` / `+crc` / `+lse` / `+sha3`（模拟器硬件模板用到的全部扩展）；
- 剥掉 `-mgeneral-regs-only`，并用 `-Xclang -target-feature -general-regs-only`
  防止它被 LTO 带进 bitcode。

注意：`-march=` 后面只能跟 clang 的 **AArch64 扩展名**（`crc` / `lse` / `fp16` /
`fp16fml` / `dotprod` …）。`fullfp16` 是 LLVM 内部的 feature 名字，写进 `-march=`
会被 clang 12/14/17/19/21 一律拒绝（`unsupported argument ... to option '-march='`），
所以扩展统一走 `-Xclang -target-feature`。

---

## 目录结构

```
Wind_drivers/
├── kernel/                 内核模块源码
│   ├── entry.c             加载入口、分发入口、诊断
│   ├── memory.c            内存读写、页表翻译、页映射
│   ├── process.c           模块基址
│   ├── hide.c              文件/进程隐藏（getdents64 三符号）
│   ├── ks_gyro.c           陀螺仪（libsensorservice uprobe）
│   ├── kgsl.c              GPU kgsl hook
│   ├── ace.c               ACE 反检测伪装
│   ├── clonebp.c           克隆页断点
│   ├── pagehook.c          页级执行补丁
│   ├── sharemem.c          跨进程共享物理页
│   ├── modhide.c           模块自隐藏 (摘 module 链表 + 摘 sysfs)
│   ├── nlcomm.c            netlink 通道
│   ├── paras.c             寄生通讯
│   ├── sym.c               符号运行时解析
│   ├── windcfg.c           加载配置
│   ├── comm.h / compat.h   协议结构与兼容层
│   └── Makefile
├── user/                   用户态对接头文件
├── tools/                  编译与真机辅助脚本
│   └── flasher/            刷入器（NDK 编译，自解压全部内核产物）
└── .github/workflows/      CI 交叉编译
```

---

## 授权

| 环节 | 是否校验授权 |
|---|---|
| `wind.ko` 加载 / 运行 | 否。不读授权串，不校验签名与有效期，加载即用 |
| 通道 MAC 密钥 | 否。不再由授权串派生，改用固定握手标签 `WIND-CHAN-V1` |
| 刷入器 `wind_flash` | 是。授权串无效/到期直接退出，不执行任何刷入 |

授权串与密钥只编进刷入器（`tools/flasher/jni/lic_preset.h`，不入库），
`tools/lic_inject.py` 不再生成 `kernel/wind_lic_key.h`。

---

## 排错

| 现象 | 先看 |
|---|---|
| `Unknown symbol ... (err -2)` | 符号没导出，改走 `sym.c` 运行时解析 |
| `disagrees about version of symbol` | CRC 不符，走零 CRC 或重编 |
| `version magic ... should be` | vermagic 与真机不一致 |
| 寄生通道 `reqs=0` | `diag` 看 `paras: ... hooks=`，`hooks=0` 说明探针没挂上 |
| 隐藏无效 | `diag` 看 `hide: ... entry=`，`entry=0` 说明三符号都不对 |
| `rmmod` 报 not found | 之前执行过 `OP_MODULE_HIDE`，先 `OP_MODULE_SHOW` 恢复 |
| 读到的数据是旧值 | 切 `MODE_SAFE`，或检查目标是否为 GPU/ION 缓冲 |

关键日志关键字：`wind:` `netlink` `paras` `hide` `gyro` `bp`。

---

## 已知限制

- 隐藏依赖内核符号可见性，`CONFIG_KALLSYMS_ALL` 未开时 `getdents64` 系列查不到。
- `uring` 寄生依赖 `CONFIG_IO_URING`，Android GKI 常关，挂不上自动回退 netlink。
- 零 CRC 只跳过符号 CRC，不跳过 vermagic 尾巴、CFI、结构体布局校验，不跨内核系列生效。
  CFI 只能靠「同一内核树 + 同 CFI/LTO 配置」编出来，所以每个内核线都要单独出产物。
- 模块自隐藏后 `/sys/module/wind/parameters/diag` 也随之消失，诊断改用
  netlink 的 `OP_STATS` / `OP_MODULE_STATE`；`OP_MODULE_SHOW` 重建 sysfs 时
  `parameters/` 目录不一定回来。
- clonebp/pagehook 的部分辅助 hook（`access_remote_vm` / `mm_release` / `dup_mmap` 等）
  在激进 kprobe 黑名单内核上挂不上，相关能力降级。
