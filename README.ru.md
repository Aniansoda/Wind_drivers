# Wind Driver — драйвер ядра Android ARM64

Фреймворк чтения/записи памяти на уровне ядра для Android / Linux ARM64.
Один модуль `wind.ko`, основной канал netlink + опциональные паразитные каналы.

> Полная документация: [中文 README](README.md).

## Поддерживаемые ядра

5.10.198 · 5.15.149 · 6.1 · 6.6.66 · 6.12.58 · 6.18.21 (aarch64, zero-CRC)

## Быстрый старт

```bash
su
insmod wind.ko               # только netlink
insmod wind.ko paras=netd    # + паразитный канал netd
cat /sys/module/wind/parameters/diag
rmmod wind
```

## Инъекция касаний на уровне ядра

`touch_bind(name)` / `touch_inject(action, x, y)` находят `input_dev` тачскрина
в `input_dev_list` и напрямую внедряют события `ABS_MT_*`. Открывать
`/dev/input` не требуется.

## Самоскрытие модуля

`module_hide()` убирает модуль из глобального списка и из `/sys/module`, поэтому
`lsmod`, `/proc/modules`, `/proc/kallsyms` и `/sys/module` его не показывают.
Перед `rmmod` вызовите `module_show()`.

## Каналы связи

- **netlink** (по умолчанию): приватный протокол `AF_NETLINK`, unit 29.
- **паразитные** (`paras=`): `zygote` (process_vm_readv/writev), `netd` (sendto/recvfrom), `uring` (io_uring_enter argp).

## Автор

阿念-川上富江Tomie · 小黑 JiagNight · xuboyuan763@gmail.com

Только для изучения.
