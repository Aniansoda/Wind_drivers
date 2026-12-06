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

| 内核 | 状态 |
|---|---|
| 5.10.198 | 已适配，零 CRC 路线 |
| 5.15.149 | 已适配，零 CRC 路线 |
| 6.1 | 已适配，零 CRC 路线 |
| 6.6.66 | 真机回归过，零 CRC 路线 |
| 6.12.58 | 真机 config 对齐，零 CRC 路线 |
| 6.18.21 | 已适配，零 CRC 路线 |

- 架构：aarch64 / arm64
- 形态：可加载内核模块，`insmod` 加载、`rmmod` 卸载
- 产物：单文件 `wind.ko`，无依赖模块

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
| `touch` | bool | 1 | 内核级触摸注入总闸，`0` 时 `OP_TOUCH_BIND` 返回 `-EOPNOTSUPP` |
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
| 陀螺仪 | `OP_GYRO_INSTALL(0x10)` `OP_GYRO_REMOVE(0x11)` `OP_GYRO_SET(0x12)` `OP_GYRO_ENABLE(0x13)` `OP_GYRO_STOP(0x2C)` `OP_GYRO_RESUME(0x2D)` |
| WRP 断点 | `OP_WRPBP_SET(0x26)` `OP_WRPBP_REMOVE(0x27)` `OP_WRPBP_GET_CONFIG(0x28)` `OP_WRPBP_GET_RECORDS(0x29)` `OP_WRPBP_SET_VEC(0x2A)` `OP_WRPBP_CLEAR_RECORDS(0x2B)` `OP_WRPBP_SET_FREGS(0x56)` |
| 克隆页断点 | `OP_CLONEBP_SET(0x40)` `OP_CLONEBP_REMOVE(0x41)` `OP_CLONEBP_GET_CONFIG(0x42)` `OP_CLONEBP_GET_RECORDS(0x43)` `OP_CLONEBP_SET_RECORD(0x44)` `OP_CLONEBP_CLEAR_RECORDS(0x45)` `OP_CLONEBP_REFRESH(0x46)` `OP_CLONEBP_TIMING(0x47)` |
| ACE 伪装 | `OP_ACE_SET(0x50)` `OP_ACE_QUERY(0x51)` |
| 页 hook | `OP_PAGE_HOOK(0x57)` `OP_HOOK_VIEW(0x58)` `OP_PAGEHOOK_STAT(0x59)` |
| 共享页 | `OP_MEM_ALLOC(0x5A)` `OP_MEM_FREE(0x5B)` |
| 触摸注入 | `OP_TOUCH_BIND(0x5C)` `OP_TOUCH_INJECT(0x5D)` `OP_TOUCH_UNBIND(0x5E)` |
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

### 陀螺仪（执行断点 → WRP 稳态）
- 先执行断点定位事件缓冲地址，再转 WRP 写观察点做 X/Y 改写。

### 克隆页断点 / 页 hook
- CLONEBP：复制物理页做影子页，取指命中即 BRK 拦截改写寄存器。
- PAGE_HOOK：同 VA 双物理页，执行走影子页（补丁）、读取走原始页。

### 跨进程共享物理页
- `OP_MEM_ALLOC`：目标进程与调用者映射同一批物理页，零拷贝传递数据。

### 内核级触摸注入
- `OP_TOUCH_BIND`：按设备名前缀在 `input_dev_list` 上找到多点触摸屏并绑定，
  同时校验设备带 MT 槽且支持 `ABS_MT_SLOT`，单点设备直接拒绝。
- `OP_TOUCH_INJECT`：直接对 `input_dev` 注入 `ABS_MT_*` 事件。`action != 0`
  按下、`0` 抬起；已按下状态下再次按下复用同一 slot，即连续拖动。
- 坐标按设备 `absinfo` 的 min/max 夹住；抬起固定用按下时记住的 slot
  （用空闲 slot 抬起会留下卡死的幽灵触点）。
- 走内核 input 子系统正常分发路径，不需要打开 `/dev/input/eventN`，
  用户态看不到额外的设备 FD 持有者。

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

// 内核级触摸注入（不需要 root 打开 /dev/input）
d.touch_bind("synaptics");       // 设备名前缀，先 dmesg 里有 binding 日志
d.touch_tap(540, 1200, 40);      // 按下 40ms 后抬起
d.touch_unbind();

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
矩阵六行，全部走零 CRC 路线。

### 本地交叉编译
```bash
export ARCH=arm64
export CROSS_COMPILE=aarch64-linux-gnu-
export LLVM=1 LLVM_IAS=1
make -j"$(nproc)" M=kernel modules
```

工具链要求 clang 14+，或 aarch64-linux-gnu-gcc。内核用 `-mgeneral-regs-only` 编译，
裸汇编里的 FP/SIMD 必须写成 `.inst`。

---

## 目录结构

```
Wind_drivers/
├── kernel/                 内核模块源码
│   ├── entry.c             加载入口、分发入口、诊断
│   ├── memory.c            内存读写、页表翻译、页映射
│   ├── process.c           模块基址
│   ├── hide.c              文件/进程隐藏（getdents64 三符号）
│   ├── gyro.c / gyro_sock.c 陀螺仪
│   ├── kgsl.c              GPU kgsl hook
│   ├── ace.c               ACE 反检测伪装
│   ├── clonebp.c           克隆页断点
│   ├── pagehook.c          页级执行补丁
│   ├── sharemem.c          跨进程共享物理页
│   ├── touch.c             内核级触摸注入 (input_dev 直注 MT 事件)
│   ├── modhide.c           模块自隐藏 (摘 module 链表 + 摘 sysfs)
│   ├── wrpbp.c             WRP 数据断点
│   ├── nlcomm.c            netlink 通道
│   ├── paras.c             寄生通讯
│   ├── sym.c               符号运行时解析
│   ├── windcfg.c           加载配置
│   ├── comm.h / compat.h   协议结构与兼容层
│   └── Makefile
├── user/                   用户态对接头文件
├── tools/                  编译与真机辅助脚本
│   └── flasher/            刷入器（NDK 编译，自解压 6 内核）
└── .github/workflows/      CI 交叉编译
```

---

## 排错

| 现象 | 先看 |
|---|---|
| `Unknown symbol ... (err -2)` | 符号没导出，改走 `sym.c` 运行时解析 |
| `disagrees about version of symbol` | CRC 不符，走零 CRC 或重编 |
| `version magic ... should be` | vermagic 与真机不一致 |
| 寄生通道 `reqs=0` | `diag` 看 `paras: ... hooks=`，`hooks=0` 说明探针没挂上 |
| 隐藏无效 | `diag` 看 `hide: ... entry=`，`entry=0` 说明三符号都不对 |
| 触摸点了没反应 | `dmesg \| grep wind-touch`：`未解析到`=符号缺失，`不是多点触摸设备`=绑错设备 |
| 屏幕留死触点 | 抬起用了别的 slot；本版已改为固定复用按下时的 slot |
| `rmmod` 报 not found | 之前执行过 `OP_MODULE_HIDE`，先 `OP_MODULE_SHOW` 恢复 |
| 读到的数据是旧值 | 切 `MODE_SAFE`，或检查目标是否为 GPU/ION 缓冲 |

关键日志关键字：`wind:` `netlink` `paras` `hide` `gyro` `bp`。

---

## 已知限制

- 隐藏依赖内核符号可见性，`CONFIG_KALLSYMS_ALL` 未开时 `getdents64` 系列查不到。
- `uring` 寄生依赖 `CONFIG_IO_URING`，Android GKI 常关，挂不上自动回退 netlink。
- 零 CRC 只跳过符号 CRC，不跳过 vermagic 尾巴、CFI、结构体布局校验，不跨内核系列生效。
- 触摸注入依赖 `CONFIG_KALLSYMS_ALL`（要按名字找 `input_dev_list`），
  且目标设备的触摸屏必须是 type B 多点协议（带 MT slot 与 `ABS_MT_SLOT`）。
- 模块自隐藏后 `/sys/module/wind/parameters/diag` 也随之消失，诊断改用
  netlink 的 `OP_STATS` / `OP_MODULE_STATE`；`OP_MODULE_SHOW` 重建 sysfs 时
  `parameters/` 目录不一定回来。
- clonebp/pagehook 的部分辅助 hook（`access_remote_vm` / `mm_release` / `dup_mmap` 等）
  在激进 kprobe 黑名单内核上挂不上，相关能力降级。
