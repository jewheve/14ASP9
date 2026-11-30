#include <stdint.h>
#include <stddef.h>
/* Reconstructed control flow of SpdDataReadPei RVA 0x4c9.
 * Offline mock callbacks only; not a hardware driver. 512-byte writable buffer.
 * A read callback supplies the byte even on error; high status bit means error.
 */
typedef uint8_t (*read_mock)(void *, uint32_t, uint32_t *);
typedef void (*page_mock)(void *, uint32_t, uint32_t *);
uint32_t spd_read_model(uint8_t address, uint8_t *out, void *ctx,
                        read_mock read, page_mock page)
{
    uint32_t status = 0, page_status = 0;
    uint32_t addr = address & 0x7fu;
    size_t pos = 0;
    for (uint32_t i = 0; i < 256; ++i) {
        out[pos] = read(ctx, ((i << 7) | addr) << 1, &status);
        if (status & UINT32_C(0x80000000)) break;
        ++pos;
    }
    uint8_t type = read(ctx, (0x100u | addr) << 1, &status);
    if (type != 0x0c) return status;
    page(ctx, 0x6eu, &page_status);
    for (uint32_t i = 0; i < 256; ++i) {
        out[pos] = read(ctx, ((i << 7) | addr) << 1, &status);
        if (status & UINT32_C(0x80000000)) break;
        ++pos;
    }
    page(ctx, 0x6cu, &page_status);
    return status;
}
