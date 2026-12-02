#include "pei_core_pages.h"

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

/* Host fixture validation, distinct from the original service rules. */
static bool valid_list(struct pei_core_hob_arena *arena, size_t *start)
{
    if (!arena || !arena->bytes || arena->list < arena->base)
        return false;
    *start = arena->list - arena->base;
    if (*start > arena->capacity || arena->capacity - *start < 56)
        return false;
    size_t pos = *start;
    while (arena->capacity - pos >= 8) {
        uint8_t *h = arena->bytes + pos;
        uint64_t type = get(h, 2), length = get(h + 2, 2);
        if (pos > UINT32_MAX - arena->base)
            return false;
        if (type == UINT16_MAX)
            return (uint32_t)get(arena->bytes + *start + 48, 4) ==
                   arena->base + (uint32_t)pos;
        if (length < 8 || length > arena->capacity - pos ||
            (type == 2 && length < 48))
            return false;
        pos += (size_t)length;
    }
    return false;
}

static size_t next_allocation(const struct pei_core_hob_arena *arena, size_t pos)
{
    while (get(arena->bytes + pos, 2) != UINT16_MAX) {
        if (get(arena->bytes + pos, 2) == 2)
            return pos;
        pos += (size_t)get(arena->bytes + pos + 2, 2);
    }
    return SIZE_MAX;
}

static size_t after(const struct pei_core_hob_arena *arena, size_t pos)
{
    return pos + (size_t)get(arena->bytes + pos + 2, 2);
}

bool pei_core_merge_conventional_model(struct pei_core_hob_arena *arena,
                                        size_t *merged)
{
    size_t start;
    if (!merged || !valid_list(arena, &start))
        return false;
    *merged = 0;
    for (size_t i = next_allocation(arena, start); i != SIZE_MAX;
         i = next_allocation(arena, after(arena, i))) {
        uint8_t *a = arena->bytes + i;
        if (get(a + 40, 4) != 7)
            continue;
        uint64_t base = get(a + 24, 8), length = get(a + 32, 8);
        uint64_t end = base + length;
        /* The original inner scan is inclusive, including a zero-length self. */
        for (size_t j = next_allocation(arena, i); j != SIZE_MAX;
             j = next_allocation(arena, after(arena, j))) {
            uint8_t *b = arena->bytes + j;
            if (get(b + 40, 4) != 7)
                continue;
            uint64_t b_base = get(b + 24, 8), b_length = get(b + 32, 8);
            if (base == b_base + b_length) {
                /* The later record's base stays unchanged. */
            } else if (end == b_base) {
                put(b + 24, base, 8);
            } else {
                continue;
            }
            put(b + 32, b_length + length, 8);
            put(a, UINT16_C(0xfffe), 2);
            ++*merged;
            break;
        }
    }
    return true;
}

bool pei_core_allocate_from_hobs_model(struct pei_core_hob_arena *arena,
                                         uint32_t memory_type, uint32_t pages,
                                         uint64_t *output,
                                         struct pei_core_pages_result *out)
{
    size_t start;
    if (!out || !output || !valid_list(arena, &start))
        return false;
    *out = (struct pei_core_pages_result){.fallback_used = true};
    uint64_t length = (uint64_t)pages << 12;
    for (;;) {
        for (size_t pos = next_allocation(arena, start); pos != SIZE_MAX;
             pos = next_allocation(arena, after(arena, pos))) {
            uint8_t *h = arena->bytes + pos;
            uint64_t base = get(h + 24, 8), extent = get(h + 32, 8);
            if (get(h + 40, 4) != 7 || extent < length)
                continue;
            uint64_t candidate = (base - length + extent) & ~UINT64_C(0xfff);
            if (candidate < base)
                continue;
            struct pei_core_split_result split;
            uint32_t addr = arena->base + (uint32_t)pos;
            if (!pei_core_split_allocation_model(arena, addr, memory_type,
                                                 candidate, length, &split))
                return false;
            out->record_requests = split.requests;
            for (size_t i = 0; i < split.requests; ++i)
                out->record[i] = split.record[i];
            *output = candidate;
            out->output_written = true;
            return true;
        }
        size_t merged;
        if (!pei_core_merge_conventional_model(arena, &merged))
            return false;
        ++out->merge_passes;
        out->merged_records += merged;
        if (!merged) {
            out->status = UINT32_C(0x8000000e);
            return true;
        }
    }
}

static bool memory_type_valid(uint32_t type)
{
    return type <= 6 || type == 9 || type == 10;
}

bool pei_core_allocate_pages_model(uint8_t *state, size_t state_bytes,
                                     struct pei_core_hob_arena *arena,
                                     uint32_t memory_type, uint32_t pages,
                                     uint64_t *output,
                                     struct pei_core_pages_result *out)
{
    if (!state || state_bytes < PEI_CORE_MEMORY_STATE_MIN || !out || !output)
        return false;
    *out = (struct pei_core_pages_result){0};
    if (!memory_type_valid(memory_type)) {
        out->status = UINT32_C(0x80000002);
        return true;
    }
    uint32_t list = (uint32_t)get(state + 0x64, 4);
    if (!list) {
        out->status = UINT32_C(0xa0000002);
        return true;
    }
    size_t start;
    if (!arena || arena->list != list || !valid_list(arena, &start))
        return false;
    uint8_t *phit = arena->bytes + start;
    bool pending = state[0x69] == 0 && state[0x68] != 0;
    uint8_t *top_field = pending ? state + 0x118 : phit + 32;
    const uint8_t *bottom_field = pending ? state + 0x108 : phit + 40;
    uint64_t top = get(top_field, 8);
    uint32_t bottom = (uint32_t)get(bottom_field, 4);
    uint32_t pad = (uint32_t)top & UINT32_C(0xfff);
    if ((uint32_t)top - bottom < pad) {
        out->status = UINT32_C(0x80000009);
        return true;
    }
    top -= pad;
    put(top_field, top, 8);
    uint32_t available_pages = ((uint32_t)top - bottom) >> 12;
    if (available_pages < pages) {
        if (!pei_core_allocate_from_hobs_model(arena, memory_type, pages, output, out))
            return false;
        if (out->status & UINT32_C(0x80000000))
            out->status = UINT32_C(0x80000009);
        return true;
    }
    uint32_t size = pages << 12;
    top -= size;
    put(top_field, top, 8);
    *output = top;
    out->output_written = true;
    out->record_requests = 1;
    return pei_core_record_allocation_model(arena, memory_type, top,
                                             size, &out->record[0]);
}
