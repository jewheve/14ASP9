#include <stdint.h>

/* Offline behavior model. No port or device access. Byte-producing mock only. */
typedef uint64_t (*fan_byte_reader)(void *, uint16_t, uint16_t *);
#define INVALID UINT64_C(0x8000000000000002)
uint64_t fan_read_model(void *ctx, fan_byte_reader read, uint16_t first,
                        uint16_t second, uint32_t mode, uint8_t selector,
                        uint16_t *out)
{
    uint16_t lo = 0, hi = 0;
    if (out == 0) return INVALID;
    *out = 0;
    if (ctx == 0 || read == 0) return INVALID;
    uint64_t status = read(ctx, first, &lo);
    if (status >> 63) return status;
    if (mode <= 1) {
        status = read(ctx, second, &hi);
        if (status >> 63) return status;
        if (selector) {
            unsigned tens = (hi >> 4) & 15, ones = hi & 15;
            if (tens > 9 || ones > 9) return INVALID;
            *out = (uint16_t)((tens * 10 + ones) * 100 + lo);
            status = 0;
        } else {
            *out = (uint16_t)((hi << 8) | lo);
        }
    } else if (mode == 2) {
        if (lo == 0) return INVALID;
        *out = (uint16_t)(491520u / lo);
    }
    if (*out == UINT16_MAX) *out = 0;
    return status;
}
