# Wind Driver — модуль ядра Android ARM64

[中文](README.md) | [English](README.en.md) | [日本語](README.ja.md) | **Русский** | [한국어](README.ko.md)

Один модуль `wind.ko` для ядер Android GKI arm64 (5.4–6.18). Связь переведена на анонимный inode fd + ioctl в стиле paradise; netlink, паразитные syscall и перехват sys_call_table удалены.

## Поддерживаемые ядра

| Линия | Цели CI |
|---|---|
| 5.4 | `android12-5.4.147`, `android12-5.4.191-qgki` |
| 5.10 | `android12-5.10.198`, `vivo-5.10.246` |
| 5.15 | `android13-5.15.149`, `vivo-5.15.178` |
| 6.1 | `android14-6.1`, `vivo-6.1.145` |
| 6.6 | `android15-6.6`, `vivo-6.6.89` |
| 6.12 | `android16-6.12.23`, `vivo-6.12.58` |
| 6.18 | `android17-6.18.21` |

CFI/LTO обязательны для каждого артефакта; используется zero-CRC и поиск символов во время работы. Ядро 4.19 не поддерживается из-за отсутствия `CONFIG_CFI_CLANG`.

## Канал и протокол

```c
int fd = -1;
syscall(142, 0x7a3b9c4du, 0x2f8e1d6bu, 0, &fd);
ioctl(fd, cmd, arg);
```

kprobe на `__arm64_sys_reboot` распознаёт две magic-константы и через `task_work` устанавливает анонимный inode fd в вызывающем процессе. Все команды используют `_IOWR(0x56, nr, uint64_t)`; magic `0x56` не совпадает с `0x57` у paradise.

## Команды

Полный список находится в `kernel/comm.h` и `user/Wind-对接头文件.h`:

- Сессия: `OP_BIND`, `OP_UNBIND`, `OP_SET_MODE`
- Память: `OP_READ_MEM`, `OP_WRITE_MEM`, `OP_READ_BATCH`, `OP_WRITE_BATCH`, `OP_MODULE_BASE`, `OP_STATS`
- Скрытие: `OP_HIDE_FILE`, `OP_HIDE_PROCESS`, `OP_UNHIDE_ALL`, `OP_KGSL_HIDE`, `OP_KGSL_HOOK`
- Общие страницы: `OP_MEM_ALLOC`, `OP_MEM_FREE`
- Модуль: `OP_MODULE_HIDE`, `OP_MODULE_SHOW`, `OP_MODULE_STATE`, `OP_DIAG`
- Touch: `OP_TOUCH`, `OP_TOUCH_STATUS`, `OP_VINPUT_ACTIVE`
- Гироскоп: `OP_GYRO_SETUP`, `OP_GYRO_MOTION`, `OP_GYRO_GET`, `OP_GYRO_DISABLE`, `OP_GYRO_SCK_START/STOP/CFG/STAT`
- UDP/UXN: `OP_UDP_INIT`, `OP_UDP_READ`, `OP_UDP_STOP`, `OP_UXN`
- Точки останова/таблицы страниц: `OP_IPIBP`, `OP_PT_ADD`, `OP_PT_DEL`, `OP_PT_CLEAR`, `OP_PT_QUERY`
- IPI: `OP_IPI_SESSION`, `OP_IPI_START`, `OP_IPI_STOP`, `OP_IPI_STATS`, `OP_IPI_READ`, `OP_IPI_WRITE`

## Параметры модуля

`init_level` (по умолчанию 3), `init_skip` (битовая маска windcfg/ipibp/pt/ks_api), `transport` (0 — только символы), `hide_driver`, `hide_pid`, `hide_gpu`, `oppo_backdoor`, `force_load`, `ko_path`, `touch`, `touch_mode`, `modhide`, только чтение `diag`.

## Возможности

Чтение/запись памяти и пакетный доступ, поиск базы модуля, скрытие файлов/процессов, скрытие KGSL, общие физические страницы, самосокрытие модуля, инъекция touch и виртуальный touch, uprobe гироскопа и побочный канал, перехват UDP, UXN, IPIBP, точки останова таблиц страниц, IPI-сэмплирование/чтение/запись регистров, диагностика.

Удалено: ACE, pagehook, clonebp, ghost, отдельные команды vinput init/event, netlink и паразитные транспорты.

## Пользовательский заголовок

```cpp
#include "Wind-对接头文件.h"
c_wind w(fd);
w.initialize(pid);
w.read(addr, &val, sizeof(val));
w.write(addr, &val, sizeof(val));
```

Прошивальщик загружает модуль, открывает канал через supercall и выводит fd. Проверка лицензии отключена — прошивка выполняется независимо от статуса авторизации. Встроенные полезные данные можно загрузить через memfd без записи на диск.

Автор: 阿念-川上富江Tomie. Только для обучения и исследований.
