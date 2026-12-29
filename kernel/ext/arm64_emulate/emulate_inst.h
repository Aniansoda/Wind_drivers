#ifndef EMULATE_INST_H
#define EMULATE_INST_H

#include <asm/ptrace.h>
#include <asm/sysreg.h>
#include <linux/bits.h>
#include "../arm64_reg.h"
#include "../arm64_decode/arm64_decode.h"
#include "arm64_emulate_hw_templates.h"

 

static inline uint64_t read_gpr_or_zr(struct pt_regs *regs, uint32_t n)
{
    return (n == 31) ? 0ULL : regs->regs[n];
}

static inline void write_gpr_or_zr(struct pt_regs *regs, uint32_t n, uint64_t val, bool sf)
{
    if (n != 31) regs->regs[n] = sf ? val : (uint64_t)(uint32_t)val;
}

static inline uint64_t read_gpr_or_sp(struct pt_regs *regs, uint32_t n)
{
    return (n == 31) ? regs->sp : regs->regs[n];
}

static inline void write_gpr_or_sp(struct pt_regs *regs, uint32_t n, uint64_t val)
{
    if (n == 31) regs->sp = val;
    else regs->regs[n] = val;
}

static inline uint64_t *gpr_output_or_discard(struct pt_regs *regs, uint32_t reg, uint64_t *discard)
{
    return reg == 31 ? discard : &regs->regs[reg];
}

static inline uint64_t *gpr_output_or_sp(struct pt_regs *regs, uint32_t reg)
{
    return reg == 31 ? &regs->sp : &regs->regs[reg];
}

static inline uint64_t read_nzcv(const struct pt_regs *regs)
{
    return regs->pstate & GENMASK_ULL(31, 28);
}

static inline void write_nzcv(struct pt_regs *regs, uint64_t nzcv)
{
    regs->pstate = (regs->pstate & ~GENMASK_ULL(31, 28)) | (nzcv & GENMASK_ULL(31, 28));
}

static inline bool cond_holds(uint64_t nzcv, uint32_t cond)
{
    switch (cond >> 1)
    {
    case 0:
        return ((nzcv & PSR_Z_BIT) != 0) ^ ((cond & 1U) != 0);
    case 1:
        return ((nzcv & PSR_C_BIT) != 0) ^ ((cond & 1U) != 0);
    case 2:
        return ((nzcv & PSR_N_BIT) != 0) ^ ((cond & 1U) != 0);
    case 3:
        return ((nzcv & PSR_V_BIT) != 0) ^ ((cond & 1U) != 0);
    case 4:
        return (((nzcv & PSR_C_BIT) != 0) && ((nzcv & PSR_Z_BIT) == 0)) ^ ((cond & 1U) != 0);
    case 5:
        return (((nzcv & PSR_N_BIT) != 0) == ((nzcv & PSR_V_BIT) != 0)) ^ ((cond & 1U) != 0);
    case 6:
        return (((nzcv & PSR_Z_BIT) == 0) && (((nzcv & PSR_N_BIT) != 0) == ((nzcv & PSR_V_BIT) != 0))) ^ ((cond & 1U) != 0);
    default:
        return true;
    }
}

struct arm64_executor_entry
{
    void (*execute)(struct pt_regs *regs, struct fp_regs *fp_regs, const struct arm64_executor_entry *entry);
    struct arm64_decoded_instruction decoded;
};

bool emu_build_executor_entry(const struct arm64_decoded_instruction *decoded, struct arm64_executor_entry *entry);
void emu_execute_executor_entry(struct pt_regs *regs, struct fp_regs *fp_regs, const struct arm64_executor_entry *entry);

void (*emu_build_branch_executor(const struct arm64_decoded_instruction *decoded))(struct pt_regs *regs, struct fp_regs *fp_regs, const struct arm64_executor_entry *entry);
void (*emu_build_ldst_executor(const struct arm64_decoded_instruction *decoded))(struct pt_regs *regs, struct fp_regs *fp_regs, const struct arm64_executor_entry *entry);
void (*emu_build_simd_executor(const struct arm64_decoded_instruction *decoded))(struct pt_regs *regs, struct fp_regs *fp_regs, const struct arm64_executor_entry *entry);
void (*emu_build_immediate_executor(const struct arm64_decoded_instruction *decoded))(struct pt_regs *regs, struct fp_regs *fp_regs, const struct arm64_executor_entry *entry);
void (*emu_build_register_executor(const struct arm64_decoded_instruction *decoded))(struct pt_regs *regs, struct fp_regs *fp_regs, const struct arm64_executor_entry *entry);

bool emulate_inst(struct pt_regs *regs, struct fp_regs *fp_regs, uint32_t specified_inst);

#endif 