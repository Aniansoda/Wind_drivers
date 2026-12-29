# 断点逻辑与 emo 对齐说明（clonebp_6.0.c）

本目录的 `clonebp_6.0.c` 就是 wind.ko 里 trapless（PTE 陷阱）断点的实现，
对照 `re_ko` 里从 emo 6.6.ko 反汇编还原出的 `tlbp_* / trapless_bp_*`，
逐条把它改成与 emo **完全一致**的语义。改动前的版本可从本仓库 git 历史取到。

## 1. emo 的真实机制（re_ko/final/clonebp.c 佐证）

```
add(pid, addr):
    addr 必须 4 字节对齐；同 (pid, 4 字节对齐地址) 复用同一槽
    g_pages[16] 按页登记 {orig_pte, va, active}
    pte = 读当前 PTE
      · 已带 PTE_MARK(bit58) → orig_pte = pte & ~PTE_UXN，active=1，直接返回（幂等）
      · 否则                 → orig_pte = pte（干净值）
                              写回 pte | PTE_UXN(bit54) | PTE_MARK(bit58)
                              tlbi vaale1is + dsb ish + isb
命中(instruction abort, EC=0x20 / ISS=0x0f, permission fault L3):
    current->mm == g_tlbp_mm
    page = pc & ~0xfff -> g_pages 命中；slot = (pid, pc & ~3) 匹配
    push_record(x0..x30, sp, pc) 进 15 条环；hits++
    apply_overrides（x0..x30 / q0..q31 / sp）
    还原 orig_pte，page->active = 0
    页内逐条模拟执行（emo 自带 ARM64 解释器），PC 离开该页后收工
rearm(pid, slot) = 上面 add 里的页表操作，用于命中后重新上膛
```

`PTE_MARK(bit58)` 是驱动私有软件位，用来回答"这个 UXN 是不是我打的"；
`page_matches()` 必须同时满足 VALID + MARK + UXN + 物理页未变。

## 2. 本次改动（只有两处，其余本来就一致）

| 位置 | 改前 | 改后（= emo） |
|---|---|---|
| `cb6_page_matches()` | 只看 UXN + 物理页 | **VALID + MARK + UXN + 物理页** 四项全查 |
| `tlbp_rearm_index()` | `orig_pte = pte & ~UXN`，写回 `pte \| UXN` | 带 MARK → `orig_pte = pte & ~UXN` 且**不重写**（幂等）；不带 → `orig_pte = pte` 并写回 `pte \| UXN \| MARK` |

改后 `grep CB6_PTE_MARK` 有 4 处命中：宏定义、`page_matches()` 检查、
`tlbp_rearm_index()` 的分支、写回时置位——与 emo 的四处一一对应。

## 3. 本来就与 emo 一致的部分（未改动）

* 不加影子页、不写指令，只动 PTE 的 UXN 位做取指陷阱；
* ESR 过滤：`EC == 0x20 (IABT_LOW) && ISS == 0x0f (PERM_L3)`；
* `page = pc & ~0xfff` 找页、`insn = pc & ~3` 匹配槽（防止 4 字节内偏移误匹配）；
* 命中记录：`x0..x30 / sp / pc` 进 15 条环形缓冲，`head` 自增；
* 页内执行用 emo 自带的 ARM64 解释器（`emo_vm_emulate_batch()` + `emo_blob.c`），
  这与 emo 原版完全相同——比 KPM 版用硬件单步更贴近原实现；
* `add` 的 `addr & 3` 校验、`slot_get(pid, insn)` 复用、`g_pages[16]` 页表簿记。

## 4. 与 KPM 版（Wind-Drivers）的关系

`Wind-Drivers/wg_clonepage.c` 是同一套语义的 KernelPatch 形态实现（无内核源码树
依赖），差异只在两点，属实现手段而非语义：

1. KPM 版用 `hook(do_mem_abort / do_debug_exception)` + 硬件单步替代 emo 的解释器；
2. KPM 版 Q 寄存器只记录不写回（写回需要 fpsimd 上下文切换），
   而 wind.ko 版有 `cb6_fp_save/apply/restore`，Q 寄存器会真正写回。

## 5. 验证

本机没有 wind.ko 的内核构建树（需要对应内核源码 + 配置），所以做了两步验证：

> 现在 CI 会在带 `WIND_FULL_EMU=1` 的条目里真正编译 `ext/`（含 `emo_vm` / `emo_blob`），
> 编译期 ISA 由 `kernel/Makefile` 抬到 `-march=armv8.5-a` 并用 `-Xclang -target-feature`
> 逐项打开 `+fullfp16/+fp16fml/+dotprod/+i8mm/+bf16/+crc/+lse/+sha3`；
> `fullfp16` 不能写进 `-march=`（那是 LLVM 内部 feature 名，clang 一律拒绝）。
> 所以本节的手工验证只剩 clonebp 语义那部分，编译问题由 CI 兜底。

* 把改动的两个函数抽到桩环境模板里编译：`gcc -std=gnu11 -Wall -Wextra` 通过，
  只有桩自身的 unused 告警；
* 花括号 97/97 平衡（改动前后一致），圆括号差异来自原有注释文本，非本次引入。

真机验证建议：`insmod wind.ko` 后用驱动自带的 `clonebp` 自测入口下一次
READ_INFO，看 `hits` 是否递增、`rec[0].pc` 是否等于所挂地址；随后
`echo 0 > /sys/module/wind/parameters/...` 卸载确认目标页 PTE 已还原
（`/proc/<pid>/maps` 对应的页仍可正常执行，无 SIGSEGV）。
