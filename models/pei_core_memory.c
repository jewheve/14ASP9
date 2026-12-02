#include "pei_core_memory.h"
#include <string.h>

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

static uint8_t *span(struct pei_core_hob_arena *arena, uint32_t address,
                     size_t length)
{
    if (!arena || !arena->bytes || address < arena->base)
        return NULL;
    size_t offset = address - arena->base;
    if (offset > arena->capacity || length > arena->capacity - offset)
        return NULL;
    return arena->bytes + offset;
}

bool pei_core_install_memory_model(uint8_t *state, size_t state_bytes,
                                   uint64_t base, uint64_t length,
                                   uint32_t *status)
{
    if (!state || !status || state_bytes < PEI_CORE_MEMORY_STATE_MIN)
        return false;
    *status = 0;
    if (state[0x69] == 0) {
        put(state + 0x108, base, 8);
        put(state + 0x110, length, 8);
        put(state + 0x118, base + length, 8);
        state[0x68] = 1;
    }
    return true;
}

bool pei_core_migrate_pages_model(uint8_t *state, size_t state_bytes,
                                 struct pei_core_hob_arena *arena,
                                 uint8_t moved, struct pei_core_page_copy *copy)
{
    if (!state || state_bytes < PEI_CORE_MEMORY_STATE_MIN || !copy || !arena ||
        get(state + 0x64, 4) != arena->list)
        return false;
    uint8_t *phit = span(arena, arena->list, 56);
    if (!phit)
        return false;
    *copy = (struct pei_core_page_copy){0};
    uint64_t old_top = get(phit + 32, 8);
    uint32_t count = (uint32_t)get(phit + 16, 4) - (uint32_t)old_top;
    if (!count) {
        put(state + 0x138, 0, 4);
        return true;
    }

    uint64_t destination = (get(state + 0x118, 8) - count) & ~UINT64_C(0xfff);
    uint32_t source_low = (uint32_t)old_top;
    if (moved) {
        uint32_t delta = (uint32_t)get(state + 0x120, 4);
        source_low = state[0x124] ? source_low + delta : source_low - delta;
    }
    uint32_t destination_low = (uint32_t)destination;
    uint8_t *source_bytes = span(arena, source_low, count);
    uint8_t *destination_bytes = span(arena, destination_low, count);
    /* Fixture guards precede mutation. The original assumes valid memory. */
    if (!source_bytes || !destination_bytes)
        return false;

    put(state + 0x138, count, 4);
    put(state + 0x130, old_top, 8);
    *copy = (struct pei_core_page_copy){true, source_low, destination_low, count};
    if (source_low != destination_low)
        memmove(destination_bytes, source_bytes, count);
    bool forward = destination >= old_top;
    state[0x140] = forward ? 1 : 0;
    uint32_t difference = forward ? destination_low - (uint32_t)old_top
                                  : (uint32_t)old_top - destination_low;
    put(state + 0x13c, difference, 4);
    put(state + 0x118, destination, 8);
    return true;
}
