#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Offline payload model, not a PEI service implementation.
 * Contract: stable count >= 4, successful allocation, 20 readable table bytes.
 * Rejecting out-of-contract inputs is a test-model guard, not recovered behavior.
 */
size_t spd_hob_payload(uint8_t *out, size_t capacity, uint8_t count,
                       const uint8_t rows[20])
{
    size_t n = 6u * count;
    if (count < 4 || capacity < n) return 0;
    memset(out, 0, n);
    for (size_t i = 0; i < 4; ++i)
        out[i] = rows[5u * i + 3u];
    memcpy(out + count, rows, 20);
    return n;
}
