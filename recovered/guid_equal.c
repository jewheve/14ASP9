#include <stdint.h>

/* AL postcondition of SpdDataReadPei's fixed-GUID comparison.
 * The reference is the immutable 16-byte constant from the exact PE.
 * Both pointers must address readable ordinary RAM; no timing claim. */
uint8_t guid_equal(const uint8_t input[16], const uint8_t reference[16])
{
    for (unsigned i = 0; i < 16; ++i)
        if (input[i] != reference[i])
            return 0;
    return 1;
}
