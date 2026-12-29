# Wind Driver — Android ARM64 커널 드라이버

Android / Linux ARM64 커널 모드 메모리 읽기/쓰기 프레임워크.
단일 모듈 `wind.ko`, netlink 기본 채널 + 선택적 기생 채널.

> 자세한 내용은 [中文 README](README.md) 참조.

## 지원 커널

5.4 · 5.10 · 5.15 · 6.1 · 6.6 · 6.12 · 6.18 (aarch64, zero-CRC).
모든 산출물은 CFI 메타데이터를 포함합니다 — CI 가 각 항목마다
`CONFIG_LTO_CLANG` + `CONFIG_CFI_CLANG` 을 강제하고, `__cfi_`/`__kcfi_` 심볼도
`.kcfi_traps` 섹션도 없는 `.ko` 는 실패 처리합니다. 4.19 는 대상에서 제외
(`CONFIG_CFI_CLANG` 이 없음).

라이선스 검증은 플래셔(`tools/flasher`)에만 있습니다. 토큰이 만료/무효면
플래싱을 중단합니다. `wind.ko` 자체는 라이선스를 검증하지 않고 그대로 로드됩니다.

## 빠른 시작

```bash
su
insmod wind.ko               # netlink 전용
insmod wind.ko paras=netd    # + netd 기생 채널
cat /sys/module/wind/parameters/diag
rmmod wind
```

## 모듈 자기 은닉

`module_hide()` 는 모듈을 전역 리스트와 `/sys/module` 에서 제거하여
`lsmod`, `/proc/modules`, `/proc/kallsyms`, `/sys/module` 어디에도 보이지 않습니다.
`rmmod` 전에 `module_show()` 를 호출하세요.

## 통신 채널

- **netlink** (기본): 사설 `AF_NETLINK` 프로토콜, unit 29.
- **기생** (`paras=`): `zygote` (process_vm_readv/writev), `netd` (sendto/recvfrom), `uring` (io_uring_enter argp).

## 저자

阿念-川上富江Tomie · 小黑 JiagNight · xuboyuan763@gmail.com

학습 목적으로만 사용.
