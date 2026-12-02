#include "apob_memory_map.h"
#include "recovered.h"

#include <string.h>

static uint32_t word32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
           (uint32_t)p[3] << 24;
}

static const uint8_t *apob_data(const struct apob_map_services *services, void *context)
{
    static const uint8_t guid[16] = {
        0xf3, 0x74, 0xb1, 0x30, 0x12, 0x77, 0xca, 0x4c,
        0xbd, 0x13, 0xd0, 0xb8, 0xa8, 0x80, 0x19, 0x97,
    };
    const uint8_t *hob = next_guid_hob(services->hob_list(context));
    while (hob != NULL && !guid_equal(hob + 8, guid)) {
        size_t length = (size_t)hob[2] | (size_t)hob[3] << 8;
        hob = next_guid_hob(hob + length);
    }
    if (hob == NULL || !hob[24])
        return NULL;
    return services->map_apob(context, word32(hob + 32));
}

uint32_t apob_memory_map_model(const struct apob_map_services *services, void *context,
                               uint32_t *state, uint32_t *count, uint64_t *field,
                               const uint8_t **records)
{
    const uint32_t not_found = UINT32_C(0x8000000e);
    const uint32_t unsupported = UINT32_C(0x80000003);
    const uint8_t *apob = apob_data(services, context);
    if (apob == NULL)
        return not_found;

    uint32_t size = word32(apob + 8);
    if (word32(apob) != UINT32_C(0x424f5041) || size == 0 || size == UINT32_MAX) {
        *state = 0;
        return not_found;
    }
    if (word32(apob + 4) < 5) {
        *state = 0;
        services->diagnostic(context, UINT32_C(0x20320161));
        return not_found;
    }

    const uint8_t *selected = NULL;
    unsigned instances = 0;
    for (uint32_t offset = word32(apob + 12); offset < size;) {
        const uint8_t *entry = apob + offset;
        if (word32(entry) == 9 && word32(entry + 4) == 9 && word32(entry + 8) == 0) {
            selected = entry;
            ++instances;
        }
        offset += word32(entry + 12);
    }
    if (instances > 1) {
        services->diagnostic(context, UINT32_C(0x20320241));
        return unsupported;
    }
    if (selected == NULL)
        return not_found;

    /* First snapshot: the count is read before the allocation callback. */
    uint8_t prefix[0x1f0];
    memcpy(prefix, selected, sizeof(prefix));
    uint32_t range_count = word32(prefix + 0x38);
    if (range_count == 0)
        return 0;

    uint32_t length = 0x1d8u + range_count * 24u;
    uint8_t *copy;
    uint32_t status = services->allocate(context, length, &copy);
    if (status != 0)
        return status;

    /* The original fetches the published field from the second copy. */
    memcpy(copy, selected, length);
    *records = copy + 0x40;
    *field = (uint64_t)word32(copy + 0x30) | (uint64_t)word32(copy + 0x34) << 32;
    *count = range_count;
    return 0;
}
