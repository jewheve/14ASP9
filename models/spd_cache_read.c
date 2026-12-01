#include "recovered.h"

#include <string.h>

static uint16_t hob_uint16(const uint8_t *field)
{
    return (uint16_t)(field[0] | ((uint16_t)field[1] << 8));
}

static bool is_spd_hob(const uint8_t *hob)
{
    static const uint8_t guid[] = {
        0x52, 0xb4, 0xa0, 0xd9, 0xf7, 0xf7, 0xba, 0x4e,
        0x8a, 0x0f, 0x44, 0x10, 0x44, 0x2d, 0x3b, 0x63,
    };
    return hob_uint16(hob) == 4 && memcmp(hob + 8, guid, sizeof(guid)) == 0;
}

bool spd_cache_read_model(const struct spd_cache_services *services, void *ctx,
                          uint8_t address, uint8_t key_a, uint8_t key_b,
                          uint8_t out[static 512])
{
    static const uint16_t offsets_08_0a[] = {
        84, 80, 85, 81, 86, 82, 87, 83, 76, 73, 77, 74, 78, 75, 79, 88, 89, 90,
    };
    static const uint16_t offsets_0b[] = {
        127, 126, 125, 124, 123, 122, 121, 120, 119, 118, 117,
    };
    static const uint16_t offsets_0c[] = {
        328, 327, 326, 325, 324, 323, 322, 321, 320, 127, 126,
    };
    const uint8_t *hob = services->hob_list(ctx);
    while (hob_uint16(hob) != UINT16_MAX && !is_spd_hob(hob))
        hob += hob_uint16(hob + 2);
    if (hob_uint16(hob) == UINT16_MAX)
        return false;

    const uint8_t *row = hob + 24 + services->get_count(ctx);
    unsigned index = 0;
    /* The original reads the count again before the loop and after each miss. */
    while (index < services->get_count(ctx)) {
        if (row[1] == key_a && row[2] == key_b)
            break;
        row += 5;
        ++index;
    }

    const uint32_t base = UINT32_C(0xffd7b000) + index * UINT32_C(512);
    const uint32_t device = (address & 0x7fu) << 1;
    uint32_t status;
    const uint8_t type = services->read(ctx, device | (2u << 8), &status);
    if (status & UINT32_C(0x80000000))
        return false;

    const uint16_t *offsets = NULL;
    size_t count = 0;
    switch (type) {
    case 0x08:
    case 0x09:
    case 0x0a:
        offsets = offsets_08_0a;
        count = sizeof(offsets_08_0a) / sizeof(offsets_08_0a[0]);
        break;
    case 0x0b:
        offsets = offsets_0b;
        count = sizeof(offsets_0b) / sizeof(offsets_0b[0]);
        break;
    case 0x0c:
        offsets = offsets_0c;
        count = sizeof(offsets_0c) / sizeof(offsets_0c[0]);
        break;
    }

    for (size_t i = 0; i < count; ++i) {
        const uint16_t offset = offsets[i];
        const bool second_page = offset > UINT8_MAX;
        uint32_t page_status;
        if (second_page)
            services->page(ctx, 0x6e, &page_status);
        const uint8_t value = services->read(ctx, device | ((uint32_t)(uint8_t)offset << 8), &status);
        const uint8_t cached = *services->cache(ctx, base + offset, 1);
        if (second_page)
            services->page(ctx, 0x6c, &page_status);
        if (value != cached || (status & UINT32_C(0x80000000)))
            return false;
    }

    const uint8_t *entry = services->cache(ctx, base, 512);
    if (out != entry)
        memmove(out, entry, 512);
    return true;
}
