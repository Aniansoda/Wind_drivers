# 精简体积: 尺寸优化, 去除 unwinder 表
ccflags-y += -Os -fno-unwind-tables -fno-asynchronous-unwind-tables
# 生产构建: 全部日志编译为空 (pr_* / printk / dev_*)
ccflags-y += -include $(src)/windlog.h

# 单模块 wind.ko, 合并全部 .o (外部编译 make M=... modules 产出 wind.ko)
obj-m += wind.o
wind-y := sym.o memory.o process.o entry.o hide.o kgsl.o gyro.o gyro_sock.o nlcomm.o paras.o clonebp_6.0.o emo_vm.o emo_blob.o ace.o windcfg.o pagehook.o sharemem.o el0t.o modhide.o \
          ks_touch.o ks_touch_v2.o ks_udp.o ks_gyro.o uxn.o ks_api.o
