# Wind Driver — Android ARM64 Kernel Driver

Android / Linux ARM64 kernel-mode memory read/write framework.
Single module `wind.ko`, netlink primary channel + optional parasitic channels.

> Full documentation is in [中文 README](README.md).

## Supported kernels

5.4 · 5.10 · 5.15 · 6.1 · 6.6 · 6.12 · 6.18 (aarch64, zero-CRC route).
Every artifact carries CFI metadata — the CI hard-enables `CONFIG_LTO_CLANG` +
`CONFIG_CFI_CLANG` per entry and rejects any `.ko` without `__cfi_`/`__kcfi_`
symbols or a `.kcfi_traps` section. 4.19 is out of scope: it has no
`CONFIG_CFI_CLANG`.

License verification lives only in the flasher (`tools/flasher`): an invalid or
expired token aborts the flash. `wind.ko` itself checks no license and loads as-is.

## Quick start

```bash
su
insmod wind.ko               # netlink only
insmod wind.ko paras=netd    # + netd parasitic channel
cat /sys/module/wind/parameters/diag
rmmod wind
```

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
