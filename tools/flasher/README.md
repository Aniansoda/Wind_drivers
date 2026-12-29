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

菜单流程：**通讯方式** → 加载确认 → 反检测（隐藏驱动/ColorOS 后门/强制加载）→ 游戏功能（陀螺仪控制 / 进程隐藏 / GPU 隐藏）。
配置存 `/data/local/tmp/wind.cfg`，下次问是否复用。

通讯方式选项（对应内核 `paras=` 参数）：

| 选项 | 参数 | 说明 |
|---|---|---|
| prctl hook（默认） | `paras=off` | 默认，无 fd/无 socket，最隐蔽 |
| io_uring 寄生 | `paras=uring` | io_uring_enter argp（唯一保留的寄生载体） |

载入成功后会按通道类型打印五遍「Wind驱动载入操作ok」或「Wind驱动寄生操作ok」。

## 授权校验（只在刷入器里做）

`wind.ko` 本身不做任何授权校验，加载即用；**授权只在这一层拦**：

- 编译期由 `tools/lic_inject.py` 生成 `jni/lic_preset.h`（不入库），
  里面是授权串 `WIND_LIC_TOKEN` 与校验密钥 `WIND_LIC_SECRET`；
- 启动时用 `lic_core.c` 的 `lic_verify()` 校验签名与有效期；
- 无效/到期/尚未生效 → 打印 `[KEY] -> ...` 后直接退出，不执行任何刷入；
- CI 里没配 `WIND_LIC_*` Secrets 时编成"未授权"，刷入器拒绝工作。

## 内嵌载荷

CI 用 `tools/mkpayload.py` 把 `dist/*.ko` 逐条 **gzip → ChaCha20 → base64** 写进
`jni/payload.c`，每行形如：

```
{ "<family>", "<kver>", "<vermagic>", <压缩后尺寸>, <原始尺寸>, { <nonce> }, b64_N },
```

运行时 `loader.c` 的顺序是：base64 解码 → ChaCha20 解密 → 落盘 `.gz` →
`gzip -df` 解开 → 读回内存改 `vermagic` → 再校验 ELF 与 `e_machine`。
**ELF 校验必须在解压之后**——解完密得到的还是 gzip 流。

CI 的 `Self test unpack path` 会把 payload 表里每一条都按 `WIND_KVER_FORCE`
解一遍，逐条确认落盘结果是 AArch64 ELF。

## CFI

内嵌的每个 `.ko` 都由 CI 强制带 CFI 元数据（`CONFIG_LTO_CLANG` + `CONFIG_CFI_CLANG`，
并校验 `__cfi_`/`__kcfi_` 符号与 `.kcfi_traps` 段）。刷入器只负责搬运，不改变这一点；
目标内核必须是按同一条内核线、同 CFI/LTO 配置编译的，否则模块加载会因 CFI 校验失败。
