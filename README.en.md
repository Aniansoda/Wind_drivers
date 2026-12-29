# Wind Driver — Android ARM64 Kernel Module

[中文](README.md) | **English** | [日本語](README.ja.md) | [Русский](README.ru.md) | [한국어](README.ko.md)

Single-module `wind.ko` for Android GKI arm64 kernels (5.4–6.18). Communication uses a paradise-style anonymous inode fd + ioctl. Netlink, parasitic syscalls, and sys_call_table hooking are removed.

## Supported kernels

| Line | CI targets |
|---|---|
| 5.4 | `android12-5.4.147`, `android12-5.4.191-qgki` |
| 5.10 | `android12-5.10.198`, `vivo-5.10.246` |
| 5.15 | `android13-5.15.149`, `vivo-5.15.178` |
| 6.1 | `android14-6.1`, `vivo-6.1.145` |
| 6.6 | `android15-6.6`, `vivo-6.6.89` |
| 6.12 | `android16-6.12.23`, `vivo-6.12.58` |
| 6.18 | `android17-6.18.21` |

CFI/LTO is mandatory for every artifact. The module uses zero-CRC version handling and runtime symbol resolution. Kernel 4.19 is unsupported because it has no `CONFIG_CFI_CLANG`.

## Channel and protocol

```c
int fd = -1;
syscall(142, 0x7a3b9c4du, 0x2f8e1d6bu, 0, &fd);
ioctl(fd, cmd, arg);
```

The module probes `__arm64_sys_reboot`, recognizes the two magic values, and installs an anonymous inode fd in the calling process via `task_work`. All commands use `_IOWR(0x56, nr, uint64_t)`; magic `0x56` is distinct from paradise's `0x57`.

## Operations

The full enum lives in `kernel/comm.h` and is mirrored in `user/Wind-对接头文件.h`:

- Session: `OP_BIND`, `OP_UNBIND`, `OP_SET_MODE`
- Memory: `OP_READ_MEM`, `OP_WRITE_MEM`, `OP_READ_BATCH`, `OP_WRITE_BATCH`, `OP_MODULE_BASE`, `OP_STATS`
- Hiding: `OP_HIDE_FILE`, `OP_HIDE_PROCESS`, `OP_UNHIDE_ALL`, `OP_KGSL_HIDE`, `OP_KGSL_HOOK`
- Shared pages: `OP_MEM_ALLOC`, `OP_MEM_FREE`
- Module: `OP_MODULE_HIDE`, `OP_MODULE_SHOW`, `OP_MODULE_STATE`, `OP_DIAG`
- Touch: `OP_TOUCH`, `OP_TOUCH_STATUS`, `OP_VINPUT_ACTIVE`
- Gyro: `OP_GYRO_SETUP`, `OP_GYRO_MOTION`, `OP_GYRO_GET`, `OP_GYRO_DISABLE`, `OP_GYRO_SCK_START/STOP/CFG/STAT`
- UDP/UXN: `OP_UDP_INIT`, `OP_UDP_READ`, `OP_UDP_STOP`, `OP_UXN`
- Breakpoints/page tables: `OP_IPIBP`, `OP_PT_ADD`, `OP_PT_DEL`, `OP_PT_CLEAR`, `OP_PT_QUERY`
- IPI: `OP_IPI_SESSION`, `OP_IPI_START`, `OP_IPI_STOP`, `OP_IPI_STATS`, `OP_IPI_READ`, `OP_IPI_WRITE`

## Module parameters

`init_level` (default 3), `init_skip` (bitmap: windcfg/ipibp/pt/ks_api), `transport` (0 = symbols only), `hide_driver`, `hide_pid`, `hide_gpu`, `oppo_backdoor`, `force_load`, `ko_path`, `touch`, `touch_mode`, `modhide`, and read-only `diag`.

## Features

Memory read/write and batches, module base lookup, file/process hiding, KGSL hiding, shared physical pages, module self-hiding, touch injection/virtual touch, gyro uprobe and side-channel control, UDP capture, UXN, IPIBP, page-table breakpoints, IPI register sampling/read/write, and runtime diagnostics.

Removed: ACE, pagehook, clonebp, ghost, standalone vinput init/event ops, netlink and parasitic transports.

## User header

```cpp
#include "Wind-对接头文件.h"
c_wind w(fd);
w.initialize(pid);
w.read(addr, &val, sizeof(val));
w.write(addr, &val, sizeof(val));
```

The flasher loads the module, opens the channel with the supercall, and prints the fd. License checking in the flasher is disabled; flashing proceeds regardless of authorization state. Embedded payloads can be loaded through memfd without writing to disk.

## Repository layout

- `kernel/` — driver source (single `wind.ko`)
- `user/` — user-space interface header
- `tools/flasher/` — flasher source and build files
- `tools/` — payload, license, URL, and version helper scripts
- `.github/workflows/` — CI builds

Authors: 阿念-川上富江Tomie; thanks to 小黑 — JiagNight. For study and research only.
