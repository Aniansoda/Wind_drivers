# Wind Driver — Android ARM64 カーネルモジュール

[中文](README.md) | [English](README.en.md) | **日本語** | [Русский](README.ru.md) | [한국어](README.ko.md)

Android GKI arm64 カーネル（5.4–6.18）向けの単一モジュール `wind.ko`。通信方式は paradise 風の匿名 inode fd + ioctl に変更され、netlink・寄生 syscall・sys_call_table フックは削除されました。

## 対応カーネル

| ライン | CI ターゲット |
|---|---|
| 5.4 | `android12-5.4.147`、`android12-5.4.191-qgki` |
| 5.10 | `android12-5.10.198`、`vivo-5.10.246` |
| 5.15 | `android13-5.15.149`、`vivo-5.15.178` |
| 6.1 | `android14-6.1`、`vivo-6.1.145` |
| 6.6 | `android15-6.6`、`vivo-6.6.89` |
| 6.12 | `android16-6.12.23`、`vivo-6.12.58` |
| 6.18 | `android17-6.18.21` |

全成果物で CFI/LTO を必須とし、zero-CRC と実行時シンボル解決を使用します。4.19 は `CONFIG_CFI_CLANG` がないため非対応です。

## 通信プロトコル

```c
int fd = -1;
syscall(142, 0x7a3b9c4du, 0x2f8e1d6bu, 0, &fd);
ioctl(fd, cmd, arg);
```

`__arm64_sys_reboot` の kprobe が 2 つのマジック値を認識し、`task_work` で呼び出しプロセスに匿名 inode fd をインストールします。全コマンドは `_IOWR(0x56, nr, uint64_t)` 形式で、magic `0x56` は paradise の `0x57` と重複しません。

## 操作コード

完全な列挙は `kernel/comm.h` と `user/Wind-对接头文件.h` にあります。

- セッション：`OP_BIND`、`OP_UNBIND`、`OP_SET_MODE`
- メモリ：`OP_READ_MEM`、`OP_WRITE_MEM`、`OP_READ_BATCH`、`OP_WRITE_BATCH`、`OP_MODULE_BASE`、`OP_STATS`
- 隠蔽：`OP_HIDE_FILE`、`OP_HIDE_PROCESS`、`OP_UNHIDE_ALL`、`OP_KGSL_HIDE`、`OP_KGSL_HOOK`
- 共有ページ：`OP_MEM_ALLOC`、`OP_MEM_FREE`
- モジュール：`OP_MODULE_HIDE`、`OP_MODULE_SHOW`、`OP_MODULE_STATE`、`OP_DIAG`
- タッチ：`OP_TOUCH`、`OP_TOUCH_STATUS`、`OP_VINPUT_ACTIVE`
- ジャイロ：`OP_GYRO_SETUP`、`OP_GYRO_MOTION`、`OP_GYRO_GET`、`OP_GYRO_DISABLE`、`OP_GYRO_SCK_START/STOP/CFG/STAT`
- UDP/UXN：`OP_UDP_INIT`、`OP_UDP_READ`、`OP_UDP_STOP`、`OP_UXN`
- ブレークポイント/ページテーブル：`OP_IPIBP`、`OP_PT_ADD`、`OP_PT_DEL`、`OP_PT_CLEAR`、`OP_PT_QUERY`
- IPI：`OP_IPI_SESSION`、`OP_IPI_START`、`OP_IPI_STOP`、`OP_IPI_STATS`、`OP_IPI_READ`、`OP_IPI_WRITE`

## モジュールパラメータ

`init_level`（既定 3）、`init_skip`（windcfg/ipibp/pt/ks_api のビットマップ）、`transport`（0 はシンボル解決のみ）、`hide_driver`、`hide_pid`、`hide_gpu`、`oppo_backdoor`、`force_load`、`ko_path`、`touch`、`touch_mode`、`modhide`、読み取り専用の `diag`。

## 機能

メモリ読み書き・バッチ、モジュールベース取得、ファイル/プロセス隠蔽、KGSL 隠蔽、共有物理ページ、モジュール自己隠蔽、タッチ注入と仮想タッチ、ジャイロ uprobe・側チャネル制御、UDP キャプチャ、UXN、IPIBP、ページテーブルブレークポイント、IPI レジスタサンプリング/読み書き、実行時診断。

削除済み：ACE、pagehook、clonebp、ghost、独立 vinput init/event、netlink・寄生通信。

## ユーザー側ヘッダー

```cpp
#include "Wind-对接头文件.h"
c_wind w(fd);
w.initialize(pid);
w.read(addr, &val, sizeof(val));
w.write(addr, &val, sizeof(val));
```

フラッシャーはモジュールをロードし、supercall でチャネルを開いて fd を表示します。認証チェックは無効化され、認証状態に関係なく書き込みできます。内蔵ペイロードは memfd でディスクに書かずロードできます。

## 構成

- `kernel/` — ドライバーソース（単一 `wind.ko`）
- `user/` — ユーザー側ヘッダー
- `tools/flasher/` — フラッシャーソース
- `tools/` — 補助スクリプト
- `.github/workflows/` — CI

作者：阿念-川上富江Tomie。研究・学習目的のみ。
