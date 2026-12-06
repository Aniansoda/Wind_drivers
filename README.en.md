# Wind Driver — Android ARM64 Kernel Driver

Android / Linux ARM64 kernel-mode memory read/write framework.
Single module `wind.ko`, netlink primary channel + optional parasitic channels.

> Full documentation is in [中文 README](README.md).

## Supported kernels

5.10.198 · 5.15.149 · 6.1 · 6.6.66 · 6.12.58 · 6.18.21 (aarch64, zero-CRC route)

## Quick start

```bash
su
insmod wind.ko               # netlink only
insmod wind.ko paras=netd    # + netd parasitic channel
cat /sys/module/wind/parameters/diag
rmmod wind
```

## Touch injection (kernel-side)

`touch_bind(name)` / `touch_inject(action, x, y)` inject `ABS_MT_*` events directly
into the touchscreen `input_dev` via `input_dev_list`, no `/dev/input` access needed.

## Module self-hide

`module_hide()` removes the module from the global module list and from
`/sys/module`, so `lsmod`, `/proc/modules`, `/proc/kallsyms` and `/sys/module`
no longer show it. Call `module_show()` before `rmmod`.

## Communication channels

- **netlink** (default): private `AF_NETLINK` protocol, unit 29.
- **parasitic** (`paras=`): `zygote` (process_vm_readv/writev), `netd` (sendto/recvfrom), `uring` (io_uring_enter argp).

## Author

阿念-川上富江Tomie · 小黑 JiagNight · xuboyuan763@gmail.com

For study only.
