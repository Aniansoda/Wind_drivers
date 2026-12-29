# Wind Driver — драйвер ядра Android ARM64

Фреймворк чтения/записи памяти на уровне ядра для Android / Linux ARM64.
Один модуль `wind.ko`, основной канал netlink + опциональные паразитные каналы.

> Полная документация: [中文 README](README.md).

## Поддерживаемые ядра

5.4 · 5.10 · 5.15 · 6.1 · 6.6 · 6.12 · 6.18 (aarch64, zero-CRC).
Каждый артефакт несёт метаданные CFI: CI принудительно включает
`CONFIG_LTO_CLANG` + `CONFIG_CFI_CLANG` для каждой записи и отклоняет любой `.ko`
без символов `__cfi_`/`__kcfi_` или секции `.kcfi_traps`. Ядро 4.19 вне области
поддержки — там нет `CONFIG_CFI_CLANG`.

Проверка лицензии осталась только в прошивальщике (`tools/flasher`): неверный или
просроченный токен отменяет прошивку. Сам `wind.ko` лицензию не проверяет
и загружается как есть.

## Быстрый старт

```bash
su
insmod wind.ko               # только netlink
insmod wind.ko paras=netd    # + паразитный канал netd
cat /sys/module/wind/parameters/diag
rmmod wind
```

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
