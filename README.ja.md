# Wind Driver — Android ARM64 カーネルドライバ

Android / Linux ARM64 カーネルモードのメモリ読み書きフレームワーク。
単一モジュール `wind.ko`、netlink 主チャネル + オプションの寄生チャネル。

> 詳細は [中文 README](README.md) を参照。

## 対応カーネル

5.4 · 5.10 · 5.15 · 6.1 · 6.6 · 6.12 · 6.18 (aarch64, zero-CRC)。
すべての成果物が CFI メタデータを持ちます — CI が各エントリで
`CONFIG_LTO_CLANG` + `CONFIG_CFI_CLANG` を強制し、`__cfi_`/`__kcfi_` シンボルも
`.kcfi_traps` セクションも無い `.ko` は失敗にします。4.19 は対象外
(`CONFIG_CFI_CLANG` が存在しないため)。

ライセンス検証はフラッシャ (`tools/flasher`) のみ。期限切れ・不正なトークンでは
書き込みを中止します。`wind.ko` 側はライセンス検証を行わず、そのままロードできます。

## クイックスタート

```bash
su
insmod wind.ko               # netlink のみ
insmod wind.ko paras=netd    # + netd 寄生チャネル
cat /sys/module/wind/parameters/diag
rmmod wind
```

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
