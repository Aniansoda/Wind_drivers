# Wind Driver — Android ARM64 커널 드라이버

Android / Linux ARM64 커널 모드 메모리 읽기/쓰기 프레임워크.
단일 모듈 `wind.ko`, netlink 기본 채널 + 선택적 기생 채널.

> 자세한 내용은 [中文 README](README.md) 참조.

## 지원 커널

5.10.198 · 5.15.149 · 6.1 · 6.6.66 · 6.12.58 · 6.18.21 (aarch64, zero-CRC)

## 빠른 시작

```bash
su
insmod wind.ko               # netlink 전용
insmod wind.ko paras=netd    # + netd 기생 채널
cat /sys/module/wind/parameters/diag
rmmod wind
```

## 커널 레벨 터치 주입

`touch_bind(name)` / `touch_inject(action, x, y)` 는 `input_dev_list` 에서
터치스크린 `input_dev` 를 찾아 `ABS_MT_*` 이벤트를 직접 주입합니다.
`/dev/input` 을 열 필요가 없습니다.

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
