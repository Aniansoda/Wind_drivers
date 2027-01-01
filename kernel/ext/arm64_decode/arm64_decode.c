
#include "arm64_decode.h"

#define ARM64_DECODE_CACHE_BITS     13U
#define ARM64_DECODE_CACHE_SIZE     (1U << ARM64_DECODE_CACHE_BITS)
#define ARM64_DECODE_CACHE_WAYS     16U
#define ARM64_DECODE_CACHE_WAY_BITS 4U
#define ARM64_DECODE_CACHE_BUCKETS  (ARM64_DECODE_CACHE_SIZE / ARM64_DECODE_CACHE_WAYS)

#define ARM64_DECODE_TAG_EMPTY 0x00000000U
#define ARM64_DECODE_TAG_BUSY  0x00000001U

 
static uint32_t g_arm64_decode_tags[ARM64_DECODE_CACHE_SIZE] __attribute__((__aligned__(64)));
static struct arm64_decoded_instruction g_arm64_decode_payloads[ARM64_DECODE_CACHE_SIZE] __attribute__((__aligned__(64)));

static inline uint32_t arm64_decode_cache_hash(uint32_t raw)
{
    uint32_t h = raw ^ (raw >> 16);
    return (h * 0x9E3779B1U) >> (32U - ARM64_DECODE_CACHE_BITS);
}

 
static inline int arm64_decode_cache_lookup(uint32_t raw, struct arm64_decoded_instruction *decoded)
{
    
    if (__builtin_expect(raw == ARM64_DECODE_TAG_EMPTY || raw == ARM64_DECODE_TAG_BUSY, 0)) return 0;

    uint32_t hash = arm64_decode_cache_hash(raw);
    uint32_t base = hash & ~(ARM64_DECODE_CACHE_WAYS - 1U);
    uint32_t start = hash & (ARM64_DECODE_CACHE_WAYS - 1U);
    for (uint32_t probe = 0; probe < ARM64_DECODE_CACHE_WAYS; probe++)
    {
        uint32_t way = (start + probe) & (ARM64_DECODE_CACHE_WAYS - 1U);
        uint32_t slot = base + way;
        uint32_t tag = __atomic_load_n(&g_arm64_decode_tags[slot], __ATOMIC_ACQUIRE);
        if (tag == raw)
        {
            *decoded = g_arm64_decode_payloads[slot];
            return 1;
        }
        if (tag == ARM64_DECODE_TAG_EMPTY) return 0;
    }

    return 0;
}

 
static inline void arm64_decode_cache_insert(uint32_t raw, const struct arm64_decoded_instruction *decoded)
{
    if (__builtin_expect(raw == ARM64_DECODE_TAG_EMPTY || raw == ARM64_DECODE_TAG_BUSY, 0)) return;

    uint32_t hash = arm64_decode_cache_hash(raw);
    uint32_t base = hash & ~(ARM64_DECODE_CACHE_WAYS - 1U);

    int empty_way = -1;
    uint32_t start = hash & (ARM64_DECODE_CACHE_WAYS - 1U);

    for (uint32_t probe = 0; probe < ARM64_DECODE_CACHE_WAYS; probe++)
    {
        uint32_t way = (start + probe) & (ARM64_DECODE_CACHE_WAYS - 1U);
        uint32_t tag = __atomic_load_n(&g_arm64_decode_tags[base + way], __ATOMIC_RELAXED);

        if (tag == raw) return;
        if (tag == ARM64_DECODE_TAG_EMPTY && empty_way < 0)
        {
            empty_way = (int)way;
        }
    }

    if (empty_way < 0) return;

    
    uint32_t expected = ARM64_DECODE_TAG_EMPTY;
    if (!__atomic_compare_exchange_n(&g_arm64_decode_tags[base + empty_way], &expected, ARM64_DECODE_TAG_BUSY, 0, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
    {
        return;
    }

    
    g_arm64_decode_payloads[base + empty_way] = *decoded;
    __atomic_store_n(&g_arm64_decode_tags[base + empty_way], raw, __ATOMIC_RELEASE);
}

enum arm64_decode_status arm64_decode_data_processing_immediate(uint32_t raw, struct arm64_decoded_instruction *decoded);
enum arm64_decode_status arm64_decode_data_processing_register(uint32_t raw, struct arm64_decoded_instruction *decoded);
enum arm64_decode_status arm64_decode_load_store(uint32_t raw, struct arm64_decoded_instruction *decoded);
enum arm64_decode_status arm64_decode_branch_exception_system(uint32_t raw, struct arm64_decoded_instruction *decoded);
enum arm64_decode_status arm64_decode_simd_fp(uint32_t raw, struct arm64_decoded_instruction *decoded);
enum arm64_decode_status arm64_decode_sve(uint32_t raw, struct arm64_decoded_instruction *decoded);
enum arm64_decode_status arm64_decode_sme(uint32_t raw, struct arm64_decoded_instruction *decoded);

 
static __attribute__((__noinline__)) enum arm64_decode_status arm64_decode_instruction_slow(uint32_t raw, struct arm64_decoded_instruction *decoded)
{
    enum arm64_decode_status status;

    
    __builtin_memset(decoded, 0, sizeof(*decoded));

    
    switch (ARM64_DECODE_FIELD(raw, 28, 25))
    {
    case 0x0:
        status = arm64_decode_sme(raw, decoded);
        break;
    case 0x2:
        status = arm64_decode_sve(raw, decoded);
        break;
    case 0x4:
        status = arm64_decode_load_store(raw, decoded);
        break;
    case 0x5:
        status = arm64_decode_data_processing_register(raw, decoded);
        break;
    case 0x6:
        status = arm64_decode_load_store(raw, decoded);
        break;
    case 0x7:
        status = arm64_decode_simd_fp(raw, decoded);
        break;
    case 0x8:
    case 0x9:
        status = arm64_decode_data_processing_immediate(raw, decoded);
        break;
    case 0xA:
    case 0xB:
        status = arm64_decode_branch_exception_system(raw, decoded);
        break;
    case 0xC:
        status = arm64_decode_load_store(raw, decoded);
        break;
    case 0xD:
        status = arm64_decode_data_processing_register(raw, decoded);
        break;
    case 0xE:
        status = arm64_decode_load_store(raw, decoded);
        break;
    case 0xF:
        status = arm64_decode_simd_fp(raw, decoded);
        break;
    default:
        status = ARM64_DECODE_UNALLOCATED;
        break;
    }

    if (status == ARM64_DECODE_OK) arm64_decode_cache_insert(raw, decoded);
    return status;
}

enum arm64_decode_status arm64_decode_instruction(uint32_t raw, struct arm64_decoded_instruction *decoded)
{
    if (arm64_decode_cache_lookup(raw, decoded)) return ARM64_DECODE_OK;
    return arm64_decode_instruction_slow(raw, decoded);
}
