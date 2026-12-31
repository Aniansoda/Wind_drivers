ccflags-y += -DWIND_BUILD_STAMP='"$(shell date -u +%Y%m%d-%H%M)-$(shell git -C $(src)/.. rev-parse --short HEAD 2>/dev/null || echo nogit)"'
ccflags-y += -Os -fno-unwind-tables -fno-asynchronous-unwind-tables
ccflags-y += -Wno-declaration-after-statement -Wno-gcc-compat
ifeq ($(shell test $(VERSION) -lt 5 && echo yes),yes)
ccflags-y += -std=gnu99
endif
ccflags-y += -include $(src)/ext/compat_arm64.h

obj-m += wind.o
wind-y := sym.o memory.o process.o entry.o hide.o windcfg.o sharemem.o \
          touch.o udp.o gyro.o uxn.o api.o \
          windlic.o ipibp.o windanon.o el0t.o
WIND_FULL_EMU ?= 0

wind-y += windipi.o resolve.o ptedbg.o \
          vinput.o atomics.o gyro_sck.o comm.o


ANTIRPE_OK := $(shell test $(VERSION) -gt 5 -o \( $(VERSION) -eq 5 -a $(PATCHLEVEL) -ge 10 \) && echo 1)
ifeq ($(ANTIRPE_OK),1)
ccflags-y += -DWIND_WITH_ANTIRPE=1
ccflags-y += -I$(src)/antirpe/include
ccflags-y += -I$(src)
ccflags-y += -Wno-strict-prototypes -Wno-missing-prototypes -Wno-unused-function
AR_NEW_DCACHE_FLUSH := $(shell grep -q __flush_dcache_area $(srctree)/arch/arm64/include/asm/cacheflush.h 2>/dev/null ; echo $$?)
ccflags-y += -DANTIRPE_NEW_DCACHE_FLUSH=$(AR_NEW_DCACHE_FLUSH)
wind-y += antirpe/antirpe_bridge.o \
          antirpe/src/policy.o antirpe/src/symbols.o antirpe/src/patch_arm64.o \
          antirpe/src/syscall_hook.o antirpe/src/fops_wrap.o antirpe/src/sidechannel.o \
          antirpe/src/drm_guard.o antirpe/src/mem_guard.o antirpe/src/lpe_guard.o \
          antirpe/src/mount_guard.o antirpe/src/supercall_guard.o antirpe/src/stealth.o
endif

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
ifeq ($(WIND_FULL_EMU),1)
ccflags-y += -DWIND_USE_FULL_EMULATOR
ccflags-y += -march=armv8.5-a
ccflags-y += -Xclang -target-feature -Xclang +fullfp16
ccflags-y += -Xclang -target-feature -Xclang +fp16fml
ccflags-y += -Xclang -target-feature -Xclang +dotprod
ccflags-y += -Xclang -target-feature -Xclang +i8mm
ccflags-y += -Xclang -target-feature -Xclang +bf16
ccflags-y += -Xclang -target-feature -Xclang +crc
ccflags-y += -Xclang -target-feature -Xclang +lse
ccflags-y += -Xclang -target-feature -Xclang +sha3
ifeq ($(shell test $(VERSION) -eq 5 -a $(PATCHLEVEL) -eq 10 && echo yes),yes)
ccflags-y += -fintegrated-as
endif
KBUILD_CFLAGS := $(filter-out -mgeneral-regs-only,$(KBUILD_CFLAGS))
ccflags-y += $(call cc-option,-mno-general-regs-only,)
ccflags-y += $(call cc-option,-mno-outline-atomics,)
ccflags-y += $(call cc-option,-fno-plt,)
wind-y += $(ext_objs)
endif

ccflags-y += -ffunction-sections -fdata-sections -fno-common
ccflags-y += -UDEBUG

KBUILD_CFLAGS := $(filter-out -mgeneral-regs-only,$(KBUILD_CFLAGS))
ccflags-y += $(call cc-option,-mno-general-regs-only,)
ccflags-y += $(call cc-option,-ffp-contract=off,)
