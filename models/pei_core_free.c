#include "pei_core_free.h"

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

/* Bounds and record-membership checks are host-only. */
static bool list_start(uint8_t *state, struct pei_core_hob_arena *arena,
                       size_t *start, uint32_t target, size_t *found)
{
    if (!arena || !arena->bytes || !arena->list || arena->list < arena->base ||
        get(state + 0x64, 4) != arena->list)
        return false;
    *start = arena->list - arena->base;
    *found = SIZE_MAX;
    if (*start > arena->capacity || arena->capacity - *start < 56)
        return false;
    for (size_t i = *start; arena->capacity - i >= 8;) {
        const uint8_t *h = arena->bytes + i;
        uint64_t kind = get(h, 2), length = get(h + 2, 2);
        if (i > UINT32_MAX - arena->base)
            return false;
        if (kind == UINT16_MAX)
            return get(arena->bytes + *start + 48, 4) == arena->base + i;
        if (length < 8 || length > arena->capacity - i ||
            (kind == 2 && length < 48))
            return false;
        if (kind == 2 && arena->base + i == target)
            *found = i;
        i += (size_t)length;
    }
    return false;
}

static size_t next_type2(const struct pei_core_hob_arena *arena, size_t i)
{
    while (get(arena->bytes + i, 2) != UINT16_MAX) {
        if (get(arena->bytes + i, 2) == 2)
            return i;
        i += (size_t)get(arena->bytes + i + 2, 2);
    }
    return SIZE_MAX;
}

bool pei_core_reclaim_top_model(uint8_t *state, size_t state_bytes,
                                struct pei_core_hob_arena *arena,
                                uint32_t record_address, size_t *reclaimed)
{
    size_t start, pos;
    if (!state || state_bytes < PEI_CORE_MEMORY_STATE_MIN || !reclaimed ||
        !list_start(state, arena, &start, record_address, &pos) || pos == SIZE_MAX)
        return false;
    *reclaimed = 0;
    uint8_t *top = state[0x69] == 0 && state[0x68] != 0 ?
                   state + 0x118 : arena->bytes + start + 32;
    if (get(arena->bytes + pos + 24, 8) != get(top, 8))
        return true;
    /* Initial record is supplied by the caller. Subsequent records must be
     * conventional and begin at the current top. Each removal restarts scan. */
    for (;;) {
        uint8_t *h = arena->bytes + pos;
        put(top, get(top, 8) + get(h + 32, 8), 8);
        put(h, UINT16_C(0xfffe), 2);
        ++*reclaimed;
        pos = next_type2(arena, start);
        while (pos != SIZE_MAX) {
            h = arena->bytes + pos;
            if (get(h + 40, 4) == 7 && get(h + 24, 8) == get(top, 8))
                break;
            pos = next_type2(arena, pos + (size_t)get(h + 2, 2));
        }
        if (pos == SIZE_MAX)
            return true;
    }
}

bool pei_core_free_pages_model(uint8_t *state, size_t state_bytes,
                               struct pei_core_hob_arena *arena,
                               uint64_t base, uint32_t pages,
                               struct pei_core_free_result *out)
{
    if (!state || state_bytes < PEI_CORE_MEMORY_STATE_MIN || !out)
        return false;
    *out = (struct pei_core_free_result){0};
    uint64_t length = (uint64_t)pages << 12;
    uint64_t end = base + length;
    if (!pages || (base & UINT64_C(0xfff)) || end - 1 <= base) {
        out->status = UINT32_C(0x80000002);
        return true;
    }
    if (!get(state + 0x64, 4)) {
        out->status = UINT32_C(0xa0000002);
        return true;
    }
    size_t start, ignored;
    if (!list_start(state, arena, &start, 0, &ignored))
        return false;
    for (size_t pos = next_type2(arena, start); pos != SIZE_MAX;
         pos = next_type2(arena, pos + (size_t)get(arena->bytes + pos + 2, 2))) {
        const uint8_t *h = arena->bytes + pos;
        uint64_t old_base = get(h + 24, 8);
        if (get(h + 40, 4) == 7 || base < old_base ||
            end > old_base + get(h + 32, 8))
            continue;
        out->selected_record = arena->base + (uint32_t)pos;
        if (!pei_core_split_allocation_model(arena, out->selected_record, 7,
                                             base, length, &out->split))
            return false;
        return pei_core_reclaim_top_model(state, state_bytes, arena,
                                          out->selected_record,
                                          &out->reclaimed_records);
    }
    out->status = UINT32_C(0x8000000e);
    return true;
}
