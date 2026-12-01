# wind_selftest — wind.ko 全功能自测

单文件 C++ 自测程序，覆盖驱动对外暴露的全部操作码。默认**绑定自己**，
用 mmap 现造代码页/数据页，不依赖任何外部游戏或进程，可直接在测试机上跑。

## 编译

```sh
# 设备上（NDK）
ndk-build NDK_PROJECT_PATH=. APP_BUILD_SCRIPT=Android.mk
adb push libs/arm64-v8a/wind_selftest /data/local/tmp/

# 或本机/交叉工具链
make CXX=aarch64-linux-gnu-g++-14
```

## 运行

```sh
su
insmod wind.ko            # 或按刷入器方式加载
/data/local/tmp/wind_selftest            # 全量
/data/local/tmp/wind_selftest --quick    # 跳过并发压力
/data/local/tmp/wind_selftest --pid 1234 # 以外部进程为目标做跨进程用例
```

退出码：0 = 无 FAIL；1 = 有 FAIL；2 = 通道/绑定直接失败。

输出三态：

| 标记 | 含义 |
|------|------|
| PASS | 功能按预期 |
| FAIL | 返回码/数据不对（会打印 ret 与 errno） |
| SKIP | 当前设备不具备条件（无 gyro、无硬件断点、kprobe 符号不可见、非 aarch64 等） |

SKIP 不是失败；真机上大量 SKIP 通常说明内核配置或符号可见性不满足。

## 用例覆盖

| 分组 | 覆盖的操作 / 验证点 |
|------|--------------------|
| 通道/协议 | netlink 23..31、`/dev/windc`、`/dev/null` ioctl；`OP_STATS`；未知 opcode 返回 `-ENOTTY` |
| 会话 | `OP_BIND`（自身/0/1/不存在 pid）、`OP_UNBIND`、未绑定返回 `-ENOTCONN`、`OP_SET_MODE` |
| 内存 | `OP_READ_MEM`/`OP_WRITE_MEM` 4KB 与非对齐、非法地址不崩、`OP_READ_BATCH`/`OP_WRITE_BATCH` 8 段、count 边界 |
| 跨进程 | fork + 共享页：读子进程、写子进程、子进程回读确认；`OP_MODULE_BASE` 解析 libc 与未知模块 |
| 隐藏 | `OP_HIDE_FILE`（目录项消失/恢复）、`OP_HIDE_PROCESS`（/proc 项消失）、`OP_UNHIDE_ALL` |
| KGSL | `OP_KGSL_HIDE`、`OP_KGSL_HOOK`（不支持则 SKIP） |
| GYRO | `OP_GYRO_INSTALL/SET/ENABLE/STOP/RESUME/REMOVE` |
| CLONEBP | 安装 1 点后**执行必须被 BRK 改写**（影子页真生效）、`GET_CONFIG`/`GET_RECORDS`、`SET_RECORD`、`CLEAR_RECORDS`、`REFRESH`、`TIMING`、`REMOVE` 后 PTE 复原 |
| PAGE_HOOK | 安装补丁后执行取到补丁、`PAGEHOOK_STAT` 状态、`HOOK_VIEW` 切数据视角后执行仍回切影子页、移除后复原 |
| SHAREMEM | `OP_MEM_ALLOC` 双向可见（caller 写 → target 读；target 写 → caller 读）、`OP_MEM_FREE`、重复释放、size=0 |
| WRPBP | 硬件写观察点、`SET_VEC` 写回、`GET_CONFIG`/`GET_RECORDS`、`SET_FREGS`、`CLEAR_RECORDS`、`REMOVE` |
| ACE | `OP_ACE_SET` 特性开关、`OP_ACE_QUERY`（FEATURES/STAT/PKGNAME） |
| 并发 | 多通道多线程并发读写，验证 netlink 分发无串包/无崩溃 |
| 收尾 | `OP_UNBIND` 后读操作返回 `-ENOTCONN` |

## 与 P0 修复的对应关系

- `CLONEBP` 组第 1 条（执行被 BRK 拦下并改写 x0）直接验证 **P0-1 影子页安装状态** 与 **P0-3 用户指令读取**；
  修复前该用例必然拿到原返回值 1（"假成功"）。
- `CLONEBP_REMOVE` 后的"执行恢复原行为"验证卸载时 PTE 写回的是**原始 PTE**而不是带 UXN 的过渡态，
  否则会 SIGSEGV（程序用 `sigsetjmp` 捕获并报 FAIL，不会带崩整个测试）。
- `PAGE_HOOK` 组的"执行命中补丁"验证 **P0-2**：安装即切 SHADOW；
  "数据视角下执行仍走补丁"验证 ORIG→IABT→SHADOW 的回切链路。
- `GET_RECORDS` 验证 **P0-6** 的 kretprobe 路径（远程读补影子页）在配置/记录接口上的一致性。
- `ACE_QUERY` 验证 **P0-4/P0-5** 修复后 kprobe 不再 oops：读 `/proc/<pid>/comm`、`/proc/kallsyms` 时目标进程存活。

## 注意

- 这些用例会改目标进程的页表/断点，**只在测试机跑**，不要在日常机或带 Play Integrity 的环境跑。
- `HIDE_*`/`GYRO`/`WRPBP` 依赖具体内核配置（`CONFIG_KPROBES`、`CONFIG_HW_BREAKPOINT`、
  `CONFIG_KALLSYMS_ALL`）与设备节点，SKIP 属正常。
- clonebp 与 pagehook 都会 hook `el0t_64_sync_handler`，程序里严格串行：前一组 remove 完再跑下一组。
- 全程结束会 `UNBIND`/`UNHIDE_ALL`/解绑 watch，异常退出时建议重新 `rmmod && insmod` 再测。
