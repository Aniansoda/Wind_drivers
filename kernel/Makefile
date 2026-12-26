# 精简体积: 尺寸优化, 去除 unwinder 表
ccflags-y += -DWIND_BUILD_STAMP='"$(shell date -u +%Y%m%d-%H%M)-$(shell git -C $(src)/.. rev-parse --short HEAD 2>/dev/null || echo nogit)"'
ccflags-y += -Os -fno-unwind-tables -fno-asynchronous-unwind-tables
# 4.x 内核默认 -std=gnu89，移植来的解码器/执行器用了 C99 的循环内声明，
# 只对 <5 的树放宽到 gnu99，不影响 5.x/6.x
ifeq ($(shell test $(VERSION) -lt 5 && echo yes),yes)
ccflags-y += -std=gnu99
endif
# 生产构建: 全部日志编译为空 (pr_* / printk / dev_*)
ccflags-y += -include $(src)/windlog.h
ccflags-y += -include $(src)/ext/compat_arm64.h

# 单模块 wind.ko, 合并全部 .o (外部编译 make M=... modules 产出 wind.ko)
obj-m += wind.o
wind-y := sym.o memory.o process.o entry.o hide.o kgsl.o paras.o ace.o windcfg.o pagehook.o sharemem.o modhide.o \
          touch.o udp.o gyro.o uxn.o api.o \
          windlic.o lic_core.o ipibp.o hookch.o windhook.o brkbp.o vten.o el0t.o emo_vm.o emo_blob.o
# 完整 ARM64 模拟器开关（默认关：需要 FP/SIMD 汇编，内核默认禁止）
#   make ... WIND_FULL_EMU=1 可打开（同时会剥离 -mgeneral-regs-only）
WIND_FULL_EMU ?= 0

# 从 lsnbm/Linux-android-arm64 移植的模块
# 原版补丁层：默认参与编译（windmem/windinsn/windcfi/windchan）
WIND_WINDPATCH ?= 1
ifeq ($(WIND_WINDPATCH),1)
ccflags-y += -DWIND_USE_WINDPATCH
wind-y += windmem.o windinsn.o windcfi.o windchan.o
endif

wind-y += ksym_each.o windipi.o windhw.o vmrw.o resolve.o devadapt.o ptedbg.o \
          ghost.o vinput.o atomics.o gyro_sck.o comm.o


# 移植的 ARM64 解码器 / 指令执行器（完整实现，非替代方案）
ext_objs := ext/arm64_decode/arm64_decode.o \
            ext/arm64_decode/arm64_decode_branch.o \
            ext/arm64_decode/arm64_decode_immediate.o \
            ext/arm64_decode/arm64_decode_ldst.o \
            ext/arm64_decode/arm64_decode_register.o \
            ext/arm64_decode/arm64_decode_simd.o \
            ext/arm64_decode/arm64_decode_sme.o \
            ext/arm64_decode/arm64_decode_sve.o \
            ext/arm64_emulate/emulate_inst.o \
            ext/arm64_emulate/arm64_emulate_branch.o \
            ext/arm64_emulate/arm64_emulate_immediate.o \
            ext/arm64_emulate/arm64_emulate_ldst.o \
            ext/arm64_emulate/arm64_emulate_register.o \
            ext/arm64_emulate/arm64_emulate_simd.o \
            ext/arm64_encode/arm64_encode.o
# 完整 ARM64 模拟器：需要 FP/SIMD 汇编（Q0-Q31），
# 而内核默认 -mgeneral-regs-only 禁止；只有在工具链允许时才开：
#   make ... WIND_FULL_EMU=1
ifeq ($(WIND_FULL_EMU),1)
ccflags-y += -DWIND_USE_FULL_EMULATOR
# 模拟器的硬件模板用了 LSE 原子指令、CRC、FP16(含 FMLAL)、dotprod、
# i8mm、BF16、SHA3，内核默认 -march=armv8-a 不允许。
#
# 注意：-march= 后面的扩展名必须用 clang 的 AArch64 扩展名
# (crc / lse / fp16 / fp16fml / dotprod ...)，而 fullfp16 只是 LLVM
# 内部的 -target-feature 名字，写进 -march 会被所有版本的 clang 拒绝：
#   clang: error: unsupported argument 'armv8.5-a+crc+lse+fullfp16'
#          to option '-march='
# （clang-14 措辞不同但同样是拒绝。）
# 因此 -march 只保留合法的架构基线，具体特性统一用 -Xclang -target-feature
# 打开：这条路径不经过 -march 的扩展名解析，clang 12/14/17/19/21 均可用。
# 名称一律用 -target-feature 的 +xxx 形式（合法且不会触发
# "not a recognized feature"）；-march 只保留合法基线。
ccflags-y += -march=armv8.5-a
ccflags-y += -Xclang -target-feature -Xclang +fullfp16
ccflags-y += -Xclang -target-feature -Xclang +fp16fml
ccflags-y += -Xclang -target-feature -Xclang +dotprod
ccflags-y += -Xclang -target-feature -Xclang +i8mm
ccflags-y += -Xclang -target-feature -Xclang +bf16
ccflags-y += -Xclang -target-feature -Xclang +crc
ccflags-y += -Xclang -target-feature -Xclang +lse
ccflags-y += -Xclang -target-feature -Xclang +sha3
# 5.10 的 Kbuild 会传 -no-integrated-as，交给 binutils 的 as；
# 那个 as 不认 clang 的 fullfp16 拼法，也常因参数不匹配直接失败。
# 强制用 clang 自己的集成汇编器，它认识 -march 里的全部特性。
ifeq ($(shell test $(VERSION) -eq 5 -a $(PATCHLEVEL) -eq 10 && echo yes),yes)
ccflags-y += -fintegrated-as
endif
# 打开模拟器时必须去掉 -mgeneral-regs-only（它禁止 Q0-Q31），
# 这里用 make 层面剥离，作用于本模块全部目标文件
KBUILD_CFLAGS := $(filter-out -mgeneral-regs-only,$(KBUILD_CFLAGS))
# clang 把 -mgeneral-regs-only 落成目标特性写进 bitcode，
# LTO 合并时仍生效，会让 ld.lld 报 constraint 'w' 无法分配。
# 取反拼法并非所有 clang 版本都认，用 cc-option 探测：
# 支持就加，不支持就静默跳过（避免 "not a recognized feature" 刷屏）。
ccflags-y += $(call cc-option,-mno-general-regs-only,)
# 强制开启 LSE 后，clang 仍可能为兼容旧 CPU 生成 outline atomics 调用
# （__aarch64_ldadd4_acq_rel 等），这些外部调用会变成
# R_AARCH64_PLT32 重定位，而模块加载器不支持：
#   module wind: unsupported RELA relocation: 311
# 关掉 outline atomics，并用 -fno-plt 避免生成 PLT 调用。
ccflags-y += $(call cc-option,-mno-outline-atomics,)
ccflags-y += $(call cc-option,-fno-plt,)
wind-y += $(ext_objs)
endif

# 体积：分节 + 链接期回收未用代码，并去掉调试信息
ccflags-y += -ffunction-sections -fdata-sections -fno-common
ccflags-y += -UDEBUG


# 注意：这里不加 --gc-sections。
# 4.19 的 binutils ld 对可重定位(.ko)链接要求显式 -e/-u 根符号，
# 加了这个参数会直接报 "requires a defined symbol root"。
# 体积压缩交给 -ffunction-sections 与载荷 gzip。

# ---- 消除 modpost 的三个软浮点符号与两个 CFI 运行期符号 ----
# 1) 无条件剥离 -mgeneral-regs-only：否则 float 运算会退化成 libgcc 调用
#    （__floatsisf / __divsf3），内核不导出这些符号。
KBUILD_CFLAGS := $(filter-out -mgeneral-regs-only,$(KBUILD_CFLAGS))
ccflags-y += $(call cc-option,-mno-general-regs-only,)
# 2) 禁止把 a*b+c 合成为 fma：arm64 的 fmaf 是库函数，内核没有导出。
ccflags-y += $(call cc-option,-ffp-contract=off,)
# 3) CFI 插桩保持开启。
#    关闭它会连模块函数的 __cfi_<func> 类型哈希一起消失，
#    内核通过 sys_call_table 间接调用我们的处理函数时
#    __cfi_slowpath 找不到类型信息 → 直接 abort → 卡死重启。
#    __cfi_slowpath / __ubsan_handle_cfi_check_fail_abort 这两个
#    "未定义"由内核在运行时提供，属正常情况，保持开启。
