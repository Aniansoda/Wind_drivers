# wind 驱动刷入器（AIDE / ndk-build）

可执行 ELF，不是 .so。走 `BUILD_EXECUTABLE`。

## AIDE

1. AIDE 新建「C/C++ 原生项目」，把整个 `flasher/` 目录当项目根。
2. 目录结构：

```
flasher/
└── jni/
    ├── Android.mk
    ├── Application.mk
    └── main.c
```

3. 直接 Build，产物 `flasher/libs/arm64-v8a/wind_flash`。

```sh
adb push libs/arm64-v8a/wind_flash /data/local/tmp/
adb shell su -c "chmod 755 /data/local/tmp/wind_flash"
adb shell su -c "/data/local/tmp/wind_flash /data/local/tmp/wind.ko"
```

## 命令行 ndk-build

```sh
cd flasher
$NDK/ndk-build NDK_PROJECT_PATH=. APP_BUILD_SCRIPT=jni/Android.mk \
               NDK_APPLICATION_MK=jni/Application.mk
```

## 参数

```
wind_flash [ko路径]       默认 /data/local/tmp/wind.ko
```

菜单流程：**通讯方式** → 加载确认 → 反检测（隐藏驱动/ColorOS 后门/强制加载）→ 游戏功能（陀螺仪控制 / 触摸控制 / 进程隐藏 / GPU 隐藏）。
配置存 `/data/local/tmp/wind.cfg`，下次问是否复用。

通讯方式选项（对应内核 `paras=` 参数）：

| 选项 | 参数 | 说明 |
|---|---|---|
| Netlink 私有协议 | `paras=off` | 默认，最稳 |
| Zygote 寄生 | `paras=zygote` | process_vm_readv/writev |
| Netd 寄生 | `paras=netd` | sendto/recvfrom |
| io_uring 寄生 | `paras=uring` | io_uring_enter argp |

「触摸控制」对应内核 `touch=1/0`：关掉后 `OP_TOUCH_BIND` 返回 `-EOPNOTSUPP`，
注入直接 no-op。默认开。

载入成功后会按通道类型打印五遍「Wind驱动载入操作ok」或「Wind驱动寄生操作ok」。
