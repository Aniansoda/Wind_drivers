LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_MODULE        := wind_selftest
LOCAL_SRC_FILES     := wind_selftest.cpp
LOCAL_C_INCLUDES    := $(LOCAL_PATH)/../user
LOCAL_CPPFLAGS      := -std=gnu++17 -Wall -Wextra -O2
LOCAL_LDLIBS        := -llog -pthread
include $(BUILD_EXECUTABLE)
