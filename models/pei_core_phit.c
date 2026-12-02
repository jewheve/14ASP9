#include "pei_core_phit.h"

static void put(uint8_t *p, uint64_t value, unsigned width)
{
    for (unsigned i = 0; i < width; ++i)
        p[i] = (uint8_t)(value >> (8 * i));
}

static void header(uint8_t *p, uint16_t type, uint16_t length)
{
    put(p, type, 2);
    put(p + 2, length, 2);
    put(p + 4, 0, 4);
}

bool pei_core_init_phit_model(struct pei_core_hob_arena *arena, uint32_t size)
{
    if (!arena || !arena->bytes || arena->list < arena->base ||
        arena->list > UINT32_MAX - 64)
        return false;
    size_t offset = arena->list - arena->base;
    if (offset > arena->capacity || arena->capacity - offset < 64)
        return false;
    uint8_t *p = arena->bytes + offset;
    uint64_t top = (uint64_t)arena->list + size;
    header(p, 1, 56);
    put(p + 8, 9, 4);
    put(p + 12, 0, 4);
    put(p + 16, top, 8);
    put(p + 24, arena->list, 8);
    put(p + 32, top, 8);
    put(p + 40, arena->list + 64, 8);
    put(p + 48, arena->list + 56, 8);
    header(p + 56, UINT16_MAX, 8);
    return true;
}
