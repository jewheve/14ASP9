#include "pei_memory_selection.h"
#include "amd_map_builder.h"
#include "recovered.h"

#include <string.h>

static const uint8_t *find_hob(const uint8_t *list, const uint8_t guid[16])
{
    const uint8_t *hob = next_guid_hob(list);
    while (hob != NULL && !guid_equal(hob + 8, guid)) {
        size_t length = (size_t)hob[2] | (size_t)hob[3] << 8;
        hob = next_guid_hob(hob + length);
    }
    return hob;
}

static uint32_t read32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint64_t read64(const uint8_t *p)
{
    return (uint64_t)read32(p) | (uint64_t)read32(p + 4) << 32;
}

void pei_memory_select_model(const uint8_t *hobs, struct pei_memory_selection *out)
{
    static const uint8_t guid[16] = {
        0x14, 0x3d, 0xce, 0x1b, 0xfe, 0xa5, 0x0b, 0x4a,
        0x9a, 0x8d, 0x69, 0xca, 0x5d, 0x98, 0x38, 0xd3,
    };
    memset(out, 0, sizeof(*out));
    const uint8_t *map = find_hob(hobs, guid);
    uint32_t count = read32(map + 0x2a);
    const uint8_t *previous = NULL;
    for (;;) {
        const uint8_t *candidate = NULL;
        for (uint32_t i = 0; i < count; ++i) {
            const uint8_t *row = map + 0x2e + (size_t)i * 24;
            uint64_t base = read64(row);
            if (previous != NULL && base <= read64(previous))
                continue;
            if (candidate == NULL || base < read64(candidate))
                candidate = row;
        }
        if (candidate == NULL)
            break;
        previous = candidate;
        struct pei_memory_range range = {read64(candidate), read64(candidate + 8)};
        uint32_t type = read32(candidate + 16);
        if (type == AMD_MAP_AVAILABLE && range.base < UINT64_C(0x100000000)) {
            if (range.length > out->largest_low.length)
                out->largest_low = range;
            continue;
        }
        unsigned group;
        switch (type) {
        case AMD_MAP_AVAILABLE:
            group = 0;
            if (out->counts[group] == 8)
                continue;
            break;
        case AMD_MAP_UMA: group = 1; break;
        case AMD_MAP_MMIO: group = 2; break;
        default: group = 3; break;
        }
        out->groups[group][out->counts[group]++] = range;
    }
}

uint32_t pei_memory_budget_model(const uint8_t *hobs, uint32_t boot_status,
                                 uint32_t boot_mode, bool *boot_mode_queried)
{
    static const uint8_t guid[16] = {
        0x9f, 0x04, 0x19, 0x4c, 0x37, 0x41, 0xd3, 0x4d,
        0x9c, 0x10, 0x8b, 0x97, 0xa8, 0x3f, 0xfd, 0xfa,
    };
    *boot_mode_queried = false;
    const uint8_t *hob = find_hob(hobs, guid);
    if (hob == NULL)
        return 0;
    uint32_t pages = 0;
    for (const uint8_t *record = hob + 24; read32(record) != 16; record += 8)
        pages += read32(record + 4);
    if (!pages)
        return 0;
    uint32_t budget = (pages + 16u) << 12;
    *boot_mode_queried = true;
    if (!(boot_status & UINT32_C(0x80000000)) && boot_mode == 0x20)
        budget += UINT32_C(0x2000000);
    return budget;
}
