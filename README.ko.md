# Wind Driver — Android ARM64 커널 모듈

[中文](README.md) | [English](README.en.md) | [日本語](README.ja.md) | [Русский](README.ru.md) | **한국어**

Android GKI arm64 커널(5.4–6.18)용 단일 모듈 `wind.ko`입니다. 통신은 paradise 스타일의 익명 inode fd + ioctl로 변경되었으며 netlink, 기생 syscall, sys_call_table 후킹은 제거되었습니다.

## 지원 커널

| 라인 | CI 대상 |
|---|---|
| 5.4 | `android12-5.4.147`, `android12-5.4.191-qgki` |
| 5.10 | `android12-5.10.198`, `vivo-5.10.246` |
| 5.15 | `android13-5.15.149`, `vivo-5.15.178` |
| 6.1 | `android14-6.1`, `vivo-6.1.145` |
| 6.6 | `android15-6.6`, `vivo-6.6.89` |
| 6.12 | `android16-6.12.23`, `vivo-6.12.58` |
| 6.18 | `android17-6.18.21` |

모든 산출물에 CFI/LTO를 강제하며 zero-CRC와 런타임 심볼 조회를 사용합니다. 4.19는 `CONFIG_CFI_CLANG`이 없어 지원하지 않습니다.

## 통신 프로토콜

```c
int fd = -1;
syscall(142, 0x7a3b9c4du, 0x2f8e1d6bu, 0, &fd);
ioctl(fd, cmd, arg);
```

`__arm64_sys_reboot` kprobe가 두 매직 값을 식별하고 `task_work`로 호출 프로세스에 익명 inode fd를 설치합니다. 모든 명령은 `_IOWR(0x56, nr, uint64_t)` 형식이며 magic `0x56`은 paradise의 `0x57`과 겹치지 않습니다.

## 명령 코드

전체 목록은 `kernel/comm.h`와 `user/Wind-对接头文件.h`에 있습니다.

- 세션: `OP_BIND`, `OP_UNBIND`, `OP_SET_MODE`
- 메모리: `OP_READ_MEM`, `OP_WRITE_MEM`, `OP_READ_BATCH`, `OP_WRITE_BATCH`, `OP_MODULE_BASE`, `OP_STATS`
- 숨김: `OP_HIDE_FILE`, `OP_HIDE_PROCESS`, `OP_UNHIDE_ALL`, `OP_KGSL_HIDE`, `OP_KGSL_HOOK`
- 공유 페이지: `OP_MEM_ALLOC`, `OP_MEM_FREE`
- 모듈: `OP_MODULE_HIDE`, `OP_MODULE_SHOW`, `OP_MODULE_STATE`, `OP_DIAG`
- 터치: `OP_TOUCH`, `OP_TOUCH_STATUS`, `OP_VINPUT_ACTIVE`
- 자이로: `OP_GYRO_SETUP`, `OP_GYRO_MOTION`, `OP_GYRO_GET`, `OP_GYRO_DISABLE`, `OP_GYRO_SCK_START/STOP/CFG/STAT`
- UDP/UXN: `OP_UDP_INIT`, `OP_UDP_READ`, `OP_UDP_STOP`, `OP_UXN`
- 브레이크포인트/페이지 테이블: `OP_IPIBP`, `OP_PT_ADD`, `OP_PT_DEL`, `OP_PT_CLEAR`, `OP_PT_QUERY`
- IPI: `OP_IPI_SESSION`, `OP_IPI_START`, `OP_IPI_STOP`, `OP_IPI_STATS`, `OP_IPI_READ`, `OP_IPI_WRITE`

## 모듈 파라미터

`init_level`(기본 3), `init_skip`(windcfg/ipibp/pt/ks_api 비트맵), `transport`(0은 심볼 조회만), `hide_driver`, `hide_pid`, `hide_gpu`, `oppo_backdoor`, `force_load`, `ko_path`, `touch`, `touch_mode`, `modhide`, 읽기 전용 `diag`.

## 기능

메모리 읽기/쓰기와 배치, 모듈 베이스 조회, 파일/프로세스 숨김, KGSL 숨김, 공유 물리 페이지, 모듈 자체 숨김, 터치 주입/가상 터치, 자이로 uprobe와 사이드채널 제어, UDP 캡처, UXN, IPIBP, 페이지 테이블 브레이크포인트, IPI 레지스터 샘플링/읽기/쓰기, 런타임 진단.

제거됨: ACE, pagehook, clonebp, ghost, 독립 vinput init/event, netlink 및 기생 통신.

## 사용자 헤더

```cpp
#include "Wind-对接头文件.h"
c_wind w(fd);
w.initialize(pid);
w.read(addr, &val, sizeof(val));
w.write(addr, &val, sizeof(val));
```

플래셔는 모듈을 로드하고 supercall로 채널을 열어 fd를 출력합니다. 라이선스 검사는 비활성화되어 인증 여부와 관계없이 플래시할 수 있습니다. 내장 페이로드는 memfd로 디스크에 쓰지 않고 로드할 수 있습니다.

작성자: 阿念-川上富江Tomie. 학습·연구 목적만.
