# 交叉编译到 Android (NDK):
#   ndk-build NDK_PROJECT_PATH=. APP_BUILD_SCRIPT=Android.mk
# 本机 / Linux 自测:
#   make            # 产出 ./wind_selftest
CXX      ?= g++
CXXFLAGS ?= -std=gnu++17 -O2 -Wall -Wextra -pthread
HDR      := ../user/Wind-对接头文件.h

wind_selftest: wind_selftest.cpp $(HDR)
	$(CXX) $(CXXFLAGS) -I../user -o $@ $<

clean:
	rm -f wind_selftest

.PHONY: clean
