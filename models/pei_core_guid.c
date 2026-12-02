#include "pei_core_guid.h"

bool pei_core_guid_equal_model(const uint8_t a[16], const uint8_t b[16])
{
    if (!a || !b)
        return false;
    for (size_t word = 0; word < 4; ++word)
        for (size_t byte = 0; byte < 4; ++byte)
            if (a[word * 4 + byte] != b[word * 4 + byte])
                return false;
    return true;
}

static uint32_t read16(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8);
}

bool pei_core_find_guid_from_model(const struct pei_core_hob_arena *arena,
                                    uint32_t start, const uint8_t guid[16],
                                    uint32_t *address)
{
    if (!arena || !arena->bytes || !guid || !address ||
        arena->list < arena->base || start < arena->list)
        return false;
    size_t pos = arena->list - arena->base;
    if (pos > arena->capacity)
        return false;
    /* Host bounds validation; the native scanner assumes well-formed HOBs. */
    bool reached = false;
    while (arena->capacity - pos >= 8 && pos <= UINT32_MAX - arena->base) {
        const uint8_t *h = arena->bytes + pos;
        uint32_t current = arena->base + (uint32_t)pos;
        uint32_t type = read16(h);
        if (current == start)
            reached = true;
        if (type == UINT16_MAX) {
            if (!reached)
                return false;
            *address = 0;
            return true;
        }
        uint32_t length = read16(h + 2);
        if (length < 8 || length > arena->capacity - pos ||
            (type == 4 && length < 24))
            return false;
        if (reached && type == 4 && pei_core_guid_equal_model(guid, h + 8)) {
            *address = current;
            return true;
        }
        pos += length;
    }
    return false;
}

bool pei_core_find_guid_model(const struct pei_core_hob_arena *arena,
                               const uint8_t guid[16], uint32_t *address)
{
    return arena && pei_core_find_guid_from_model(arena, arena->list, guid, address);
}
