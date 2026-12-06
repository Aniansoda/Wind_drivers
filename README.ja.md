# Wind Driver — Android ARM64 カーネルドライバ

Android / Linux ARM64 カーネルモードのメモリ読み書きフレームワーク。
単一モジュール `wind.ko`、netlink 主チャネル + オプションの寄生チャネル。

> 詳細は [中文 README](README.md) を参照。

## 対応カーネル

5.10.198 · 5.15.149 · 6.1 · 6.6.66 · 6.12.58 · 6.18.21 (aarch64, zero-CRC)

## クイックスタート

```bash
su
insmod wind.ko               # netlink のみ
insmod wind.ko paras=netd    # + netd 寄生チャネル
cat /sys/module/wind/parameters/diag
rmmod wind
```

## タッチ注入（カーネル側）

`touch_bind(name)` / `touch_inject(action, x, y)` は `input_dev_list` から
タッチスクリーンの `input_dev` を探し、`ABS_MT_*` イベントを直接注入します。
`/dev/input` を開く必要はありません。

## モジュール自己隠蔽

`module_hide()` でモジュールをグローバルリストと `/sys/module` から外すため、
`lsmod`・`/proc/modules`・`/proc/kallsyms`・`/sys/module` のどこにも現れません。
`rmmod` の前に `module_show()` を呼んでください。

## 通信チャネル

- **netlink**（既定）: プライベート `AF_NETLINK` プロトコル、unit 29。
- **寄生**（`paras=`）: `zygote`（process_vm_readv/writev）、`netd`（sendto/recvfrom）、`uring`（io_uring_enter argp）。

## 作者

阿念-川上富江Tomie · 小黑 JiagNight · xuboyuan763@gmail.com

学習目的のみ。
