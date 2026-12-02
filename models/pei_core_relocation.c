#include "pei_core_relocation.h"

static uint64_t get(const uint8_t *p, unsigned width)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < width; ++i)
        value |= (uint64_t)p[i] << (8 * i);
    return value;
}

static void put(uint8_t *p, uint64_t value, unsigned width)
{
    for (unsigned i = 0; i < width; ++i)
        p[i] = (uint8_t)(value >> (8 * i));
}

static bool locate(const uint8_t *state, struct pei_core_hob_arena *arena,
                   size_t *offset)
{
    if (!arena || !arena->bytes || arena->list < arena->base ||
        get(state + 0x64, 4) != arena->list)
        return false;
    *offset = arena->list - arena->base;
    return *offset <= arena->capacity && arena->capacity - *offset >= 8;
}

bool pei_core_update_phit_model(const uint8_t *state, size_t state_bytes,
                                struct pei_core_hob_arena *arena)
{
    size_t offset;
    if (!state || state_bytes < PEI_CORE_MEMORY_STATE_MIN ||
        !locate(state, arena, &offset) || arena->capacity - offset < 56)
        return false;

    uint8_t *phit = arena->bytes + offset;
    uint64_t end = get(phit + 48, 8);
    uint64_t delta = get(state + 0x120, 4);
    end = state[0x124] ? end + delta : end - delta;
    uint64_t base = get(state + 0x108, 8);
    uint64_t length = get(state + 0x110, 8);
    put(phit + 48, end, 8);
    put(phit + 16, base + length, 8);
    put(phit + 24, base, 8);
    put(phit + 32, get(state + 0x118, 8), 8);
    put(phit + 40, end + 8, 8);
    return true;
}

/* Validate the declared fixture first. The pinned original assumes a
 * well-formed ordinary HOB list and does not implement this guard. */
static bool list_valid(const struct pei_core_hob_arena *arena, size_t start)
{
    size_t p = start;
    while (arena->capacity - p >= 8) {
        const uint8_t *h = arena->bytes + p;
        uint64_t type = get(h, 2), length = get(h + 2, 2);
        if (type == UINT16_MAX)
            return true;
        if (length < 8 || length > arena->capacity - p ||
            (type == 2 && length < 32))
            return false;
        p += (size_t)length;
    }
    return false;
}

bool pei_core_relocate_allocation_hobs_model(const uint8_t *state,
                                             size_t state_bytes,
                                             struct pei_core_hob_arena *arena,
                                             size_t *updated)
{
    if (!state || state_bytes < PEI_CORE_MEMORY_STATE_MIN || !updated)
        return false;
    *updated = 0;
    uint64_t count = get(state + 0x138, 4);
    if (!count)
        return true;
    size_t p;
    if (!locate(state, arena, &p) || !list_valid(arena, p))
        return false;

    uint64_t start = get(state + 0x130, 8);
    uint64_t end = start + count;
    uint64_t delta = get(state + 0x13c, 4);
    for (;;) {
        uint8_t *h = arena->bytes + p;
        uint64_t type = get(h, 2);
        if (type == UINT16_MAX)
            return true;
        if (type == 2) {
            uint64_t base = get(h + 24, 8);
            if (base >= start && base < end) {
                put(h + 24, state[0x140] ? base + delta : base - delta, 8);
                ++*updated;
            }
        }
        p += (size_t)get(h + 2, 2);
    }
}
