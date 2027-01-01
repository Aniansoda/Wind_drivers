

 
#include "arm64_decode.h"

 
enum arm64_decode_status arm64_decode_sme(uint32_t raw, struct arm64_decoded_instruction *decoded)
{
    
 
    if (!ARM64_DECODE_BIT(raw, 31)) return ARM64_DECODE_UNALLOCATED;

    return ARM64_DECODE_UNSUPPORTED;
}