#include <linux/mm.h>
#include <asm/uaccess.h>
#include "emulate_inst.h"
#include "../klog/lsdriver_log.h"

#define ARM64_EXECUTOR_CACHE_BITS     13U
#define ARM64_EXECUTOR_CACHE_SIZE     (1U << ARM64_EXECUTOR_CACHE_BITS)
#define ARM64_EXECUTOR_CACHE_WAYS     16U
#define ARM64_EXECUTOR_CACHE_WAY_BITS 4U
#define ARM64_EXECUTOR_CACHE_BUCKETS  (ARM64_EXECUTOR_CACHE_SIZE / ARM64_EXECUTOR_CACHE_WAYS)

#define ARM64_EXECUTOR_TAG_EMPTY 0x00000000U
#define ARM64_EXECUTOR_TAG_BUSY  0x00000001U

 
static uint32_t g_arm64_executor_tags[ARM64_EXECUTOR_CACHE_SIZE] __attribute__((__aligned__(64)));
static struct arm64_executor_entry g_arm64_executor_payloads[ARM64_EXECUTOR_CACHE_SIZE] __attribute__((__aligned__(64)));

static inline uint32_t arm64_executor_cache_hash(uint32_t raw)
{
    return ((raw ^ (raw >> 16)) * 0x9E3779B1U) >> (32U - ARM64_EXECUTOR_CACHE_BITS);
}

 
static inline const struct arm64_executor_entry *arm64_executor_cache_lookup(uint32_t raw)
{
    if (__builtin_expect(raw == ARM64_EXECUTOR_TAG_EMPTY || raw == ARM64_EXECUTOR_TAG_BUSY, 0)) return NULL;

    uint32_t hash = arm64_executor_cache_hash(raw);
    uint32_t base = hash & ~(ARM64_EXECUTOR_CACHE_WAYS - 1U);
    uint32_t start = hash & (ARM64_EXECUTOR_CACHE_WAYS - 1U);
    for (uint32_t probe = 0; probe < ARM64_EXECUTOR_CACHE_WAYS; probe++)
    {
        uint32_t way = (start + probe) & (ARM64_EXECUTOR_CACHE_WAYS - 1U);
        uint32_t slot = base + way;
        uint32_t tag = __atomic_load_n(&g_arm64_executor_tags[slot], __ATOMIC_ACQUIRE);
        if (tag == raw) return &g_arm64_executor_payloads[slot];
        if (tag == ARM64_EXECUTOR_TAG_EMPTY) return NULL;
    }
    return NULL;
}

 
static inline void arm64_executor_cache_insert(uint32_t raw, const struct arm64_executor_entry *entry)
{
    int empty_way = -1;
    uint32_t way;

    if (__builtin_expect(raw == ARM64_EXECUTOR_TAG_EMPTY || raw == ARM64_EXECUTOR_TAG_BUSY, 0)) return;

    uint32_t hash = arm64_executor_cache_hash(raw);
    uint32_t base = hash & ~(ARM64_EXECUTOR_CACHE_WAYS - 1U);
    uint32_t start = hash & (ARM64_EXECUTOR_CACHE_WAYS - 1U);
    for (uint32_t probe = 0; probe < ARM64_EXECUTOR_CACHE_WAYS; probe++)
    {
        way = (start + probe) & (ARM64_EXECUTOR_CACHE_WAYS - 1U);
        uint32_t tag = __atomic_load_n(&g_arm64_executor_tags[base + way], __ATOMIC_RELAXED);

        if (tag == raw) return;
        if (tag == ARM64_EXECUTOR_TAG_EMPTY && empty_way < 0) empty_way = way;
    }
    if (empty_way < 0) return;

    uint32_t expected = ARM64_EXECUTOR_TAG_EMPTY;
    if (!__atomic_compare_exchange_n(&g_arm64_executor_tags[base + empty_way], &expected, ARM64_EXECUTOR_TAG_BUSY, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) return;

    g_arm64_executor_payloads[base + empty_way] = *entry;
    __atomic_store_n(&g_arm64_executor_tags[base + empty_way], raw, __ATOMIC_RELEASE);
}

 

bool emu_build_executor_entry(const struct arm64_decoded_instruction *decoded, struct arm64_executor_entry *entry)
{
    entry->execute = NULL;
    if (decoded != &entry->decoded) entry->decoded = *decoded;

    switch (decoded->instruction_class)
    {
    case ARM64_INSTRUCTION_CLASS_LOAD_STORE:
        entry->execute = emu_build_ldst_executor(decoded);
        break;
    case ARM64_INSTRUCTION_CLASS_DATA_PROCESSING_REGISTER:
        entry->execute = emu_build_register_executor(decoded);
        break;
    case ARM64_INSTRUCTION_CLASS_DATA_PROCESSING_SIMD_FP:
        entry->execute = emu_build_simd_executor(decoded);
        break;
    case ARM64_INSTRUCTION_CLASS_DATA_PROCESSING_IMMEDIATE:
        entry->execute = emu_build_immediate_executor(decoded);
        break;
    case ARM64_INSTRUCTION_CLASS_BRANCH_EXCEPTION_SYSTEM:
        entry->execute = emu_build_branch_executor(decoded);
        break;
    default:
        return false;
    }

    return entry->execute != NULL;
}

#if defined(__clang__) && __clang_major__ >= 16
#define EMU_NO_SANITIZE_CFI __attribute__((no_sanitize("cfi", "kcfi")))
#else
#define EMU_NO_SANITIZE_CFI __attribute__((no_sanitize("cfi")))
#endif

EMU_NO_SANITIZE_CFI void inline emu_execute_executor_entry(struct pt_regs *regs, struct fp_regs *fp_regs, const struct arm64_executor_entry *entry)
{
    

 
    regs->pstate &= ~(3ULL << 10);
     
    write_fpcr(fp_regs->fpcr);
    write_fpsr(fp_regs->fpsr);

    entry->execute(regs, fp_regs, entry);
}

 

 

 
static __attribute__((__noinline__)) bool emulate_inst_slow(struct pt_regs *regs, struct fp_regs *fp_regs, uint32_t inst)
{
    struct arm64_executor_entry local_entry __attribute__((__uninitialized__));

    if (arm64_decode_instruction(inst, &local_entry.decoded) != ARM64_DECODE_OK || !emu_build_executor_entry(&local_entry.decoded, &local_entry)) return false;

    emu_execute_executor_entry(regs, fp_regs, &local_entry);
    arm64_executor_cache_insert(inst, &local_entry);
    return true;
}

bool emulate_inst(struct pt_regs *regs, struct fp_regs *fp_regs, uint32_t specified_inst)
{
    uint64_t pc_before = regs->pc;

    

 
    uaccess_enable_privileged();
    if (!specified_inst)
    {
        specified_inst = READ_ONCE(*(const uint32_t *)(uintptr_t)regs->pc);
    }

    const struct arm64_executor_entry *entry = arm64_executor_cache_lookup(specified_inst);
    if (entry)
    {
        emu_execute_executor_entry(regs, fp_regs, entry);
    }
    else if (!emulate_inst_slow(regs, fp_regs, specified_inst))
    {
        uaccess_disable_privileged();
        ls_log_always_tag("emulate_inst", "failed pc=0x%llx inst=0x%08x bytes=%02x %02x %02x %02x\n", (unsigned long long)regs->pc, specified_inst, specified_inst & 0xff, (specified_inst >> 8) & 0xff, (specified_inst >> 16) & 0xff, specified_inst >> 24);
        return false;
    }

    uaccess_disable_privileged();
    if (regs->pc == pc_before)
    {
        ls_log_always_tag("emulate_inst", "Execution failed; this may be because the PTEs corresponding to the pages containing the target address range are not writable. pc=0x%llx inst=0x%08x\n", (unsigned long long)regs->pc, specified_inst);
        return false;
    }

    return true;
}
