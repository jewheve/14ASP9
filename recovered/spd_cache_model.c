#include <stdint.h>

/* The supplied record array starts after the address bytes in a matched SPD HOB.
 * Model the original search with a stable PCD count and readable records.
 * The result is a firmware address value. This function never dereferences it.
 */
uint32_t model_spd_cache_location(const uint8_t *records, uint8_t count,
                                  uint8_t key_a, uint8_t key_b)
{
    uint32_t record = 0;

    for (; record < count; ++record) {
        const uint8_t *entry = records + 5 * record;
        if (entry[1] == key_a && entry[2] == key_b)
            break;
    }

    return UINT32_C(0xffd7b000) + record * UINT32_C(512);
}
