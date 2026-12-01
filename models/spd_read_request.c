#include "recovered.h"

#include <string.h>

static uint16_t hob_uint16(const uint8_t *field)
{
    return (uint16_t)(field[0] | ((uint16_t)field[1] << 8));
}

uint32_t spd_read_request_model(const struct spd_request_services *services, void *ctx,
                               uint8_t key_a, uint8_t key_b, uint8_t out[static 512])
{
    static const uint8_t spd_hob_guid[] = {
        0x52, 0xb4, 0xa0, 0xd9, 0xf7, 0xf7, 0xba, 0x4e,
        0x8a, 0x0f, 0x44, 0x10, 0x44, 0x2d, 0x3b, 0x63,
    };
    const uint32_t error_bit = UINT32_C(0x80000000);
    uint8_t *hob = services->hob_list(ctx);

    while (hob_uint16(hob) != UINT16_MAX) {
        if (hob_uint16(hob) == 4 && memcmp(hob + 8, spd_hob_guid, sizeof(spd_hob_guid)) == 0)
            break;
        hob += hob_uint16(hob + 2);
    }
    if (hob_uint16(hob) == UINT16_MAX)
        return UINT32_C(0x80000002);

    uint8_t *row = hob + 24 + services->get_count(ctx);
    unsigned index = 0;
    /* The original repeats the count read after a miss and keeps the
     * terminating index even when no record matches. */
    while (index < services->get_count(ctx)) {
        if (row[1] == key_a && row[2] == key_b)
            break;
        row += 5;
        ++index;
    }

    uint8_t address = spd_selector(key_a, key_b) >> 1;
    uint32_t status = services->locate_reader(ctx);
    if (!(status & error_bit)) {
        if (services->read_cache(ctx, address, key_a, key_b, out))
            status = 0;
        else
            status = services->read_device(ctx, address, out);
    }

    row[4] = !(status & error_bit);
    return status;
}
