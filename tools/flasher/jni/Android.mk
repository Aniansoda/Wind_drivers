
LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_MODULE    := wind_flash
LOCAL_SRC_FILES := main.c loader.c inflate.c chacha20.c payload.c lic_core.c
LOCAL_CFLAGS    := -Os -Wall -Wextra -Wno-unused-parameter -std=gnu11
LOCAL_LDFLAGS   := -Wl,--gc-sections \
                   -Wl,--undefined=wind_payloads \
                   -Wl,--undefined=wind_payload_cnt
LOCAL_MODULE_TAGS := optional
include $(BUILD_EXECUTABLE)
