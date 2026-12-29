#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 .ko 里的 .gnu.linkonce.this_module 撑大

背景：
  模块内嵌 struct module __this_module，大小由编译时头文件(如 5.10.198)决定。
  真机内核若是同系列但不同小版本(如 5.10.233)，其 struct module 可能更大
  (Android 追加了 cfi_check 等字段)。内核按自己的偏移往这个结构里写，
  超出我们这份结构的部分就会踩坏相邻数据 —— 表现是"加载成功但立刻崩/重启"，
  且与装不装 hook、init_level 多少都无关。

  走 0-CRC 路线时 module_layout 校验被清零跳过，内核不会替我们拦下这种错位，
  所以这里用"把段撑大"的方式留出安全余量。

做法：
  在文件末尾追加一份 原段内容 + PAD 个 0，把该段的 sh_offset/sh_size 指过去。
  ELF 允许段数据位于任意偏移，加载器按段拷贝，因此内核看到的结构体变大了。

用法：
  python3 pad_this_module.py <ko> [-n PAD] [-o 输出]
"""

import struct
import sys

SEC = b'.gnu.linkonce.this_module'


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    src = argv[1]
    pad = 512
    out = src
    i = 2
    while i < len(argv):
        if argv[i] == '-n' and i + 1 < len(argv):
            pad = int(argv[i + 1]); i += 2
        elif argv[i] == '-o' and i + 1 < len(argv):
            out = argv[i + 1]; i += 2
        else:
            sys.stderr.write('未知参数 %s\n' % argv[i]); return 2

    d = bytearray(open(src, 'rb').read())
    if d[:4] != b'\x7fELF' or d[4] != 2:
        sys.stderr.write('不是 ELF64\n'); return 1

    shoff = struct.unpack_from('<Q', d, 0x28)[0]
    es = struct.unpack_from('<H', d, 0x3A)[0]
    n = struct.unpack_from('<H', d, 0x3C)[0]
    si = struct.unpack_from('<H', d, 0x3E)[0]
    so = struct.unpack_from('<Q', d, shoff + si * es + 24)[0]
    strtab = bytes(d[so:so + struct.unpack_from('<Q', d, shoff + si * es + 32)[0]])

    target = None
    for k in range(n):
        h = shoff + k * es
        nameoff = struct.unpack_from('<I', d, h)[0]
        end = strtab.find(b'\0', nameoff)
        name = strtab[nameoff:end]
        if name == SEC:
            target = h
            break
    if target is None:
        sys.stderr.write('没有 %s 段\n' % SEC.decode()); return 1

    off = struct.unpack_from('<Q', d, target + 24)[0]
    size = struct.unpack_from('<Q', d, target + 32)[0]
    body = bytes(d[off:off + size])

    while len(d) % 16:
        d.append(0)
    new_off = len(d)
    d += body + b'\0' * pad

    struct.pack_into('<Q', d, target + 24, new_off)
    struct.pack_into('<Q', d, target + 32, size + pad)

    if out == src:
        open(out, 'wb').write(bytes(d))
    else:
        open(out, 'wb').write(bytes(d))
    print('%s: %d -> %d 字节 (+%d), 新偏移 0x%x'
          % (SEC.decode(), size, size + pad, pad, new_off))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
