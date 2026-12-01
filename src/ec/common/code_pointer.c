#include "recovered.h"

/* PSEC24WW, common CODE [0x6f91, 0x6f9d).
 * Inferred name and type. Read the three bytes of a tagged pointer via MOVC.
 * DPTR is unchanged; CODE address addition wraps at 16 bits. No device access. */
struct ec_code_pointer ec_code_pointer_load(const uint8_t code[static 65536], uint16_t dptr)
{
    struct ec_code_pointer result;
    result.tag = code[dptr];
    result.high = code[(uint16_t)(dptr + 1u)];
    result.low = code[(uint16_t)(dptr + 2u)];
    return result;
}
