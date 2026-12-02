#include "pei_core_allocation.h"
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

/* Review the synthetic list before writes; these checks are host-only.
 * The original scanner assumes ordinary well-formed HOBs. */
static bool scan(struct pei_core_hob_arena *arena, uint32_t target,
                 uint32_t *vacant, bool *target_found)
{
    if (!span(arena, arena ? arena->list : 0, 56))
        return false;
    size_t pos = arena->list - arena->base;
    *vacant = 0;
    *target_found = false;
    while (arena->capacity - pos >= 8) {
        uint8_t *h = arena->bytes + pos;
        uint64_t type = get(h, 2), length = get(h + 2, 2);
        if (pos > UINT32_MAX - arena->base)
            return false;
        uint32_t addr = arena->base + (uint32_t)pos;
        if (type == UINT16_MAX)
            return (uint32_t)get(span(arena, arena->list, 56) + 48, 4) == addr;
        if (length < 8 || length > arena->capacity - pos ||
            (type == 2 && length < 48))
            return false;
        if (type == 0xfffe && length == 48 && !*vacant)
            *vacant = addr;
        if (type == 2 && addr == target)
            *target_found = true;
        pos += (size_t)length;
    }
    return false;
}

bool pei_core_record_allocation_model(struct pei_core_hob_arena *arena,
                                      uint32_t memory_type,
                                      uint64_t base, uint64_t length,
                                      struct pei_core_record_result *out)
{
    uint32_t address;
    bool ignored;
    if (!out || !scan(arena, 0, &address, &ignored))
        return false;
    *out = (struct pei_core_record_result){0};
    if (address) {
        out->route = PEI_CORE_RECORD_REUSED;
    } else {
        struct pei_core_hob_result created;
        if (!pei_core_create_hob_model(arena, 2, 48, &created))
            return false;
        out->create_status = created.status;
        if (created.status & UINT32_C(0x80000000))
            return true;
        address = created.address;
        out->route = PEI_CORE_RECORD_CREATED;
    }
    uint8_t *h = span(arena, address, 48);
    if (!h)
        return false;
    out->address = address;
    put(h, 2, 2);
    memset(h + 8, 0, 16);
    put(h + 24, base, 8);
    put(h + 32, length, 8);
    put(h + 40, memory_type, 4);
    memset(h + 44, 0, 4);
    return true;
}

bool pei_core_split_allocation_model(struct pei_core_hob_arena *arena,
                                     uint32_t record_address,
                                     uint32_t memory_type,
                                     uint64_t base, uint64_t length,
                                     struct pei_core_split_result *out)
{
    uint32_t ignored;
    bool found;
    if (!out || !scan(arena, record_address, &ignored, &found) || !found)
        return false;
    uint8_t *record = span(arena, record_address, 48);
    if (!record)
        return false;
    *out = (struct pei_core_split_result){0};
    uint64_t old_base = get(record + 24, 8);
    uint64_t old_end = old_base + get(record + 32, 8);
    uint64_t new_end = base + length;
    uint32_t old_type = (uint32_t)get(record + 40, 4);
    if (new_end < old_end) {
        if (!pei_core_record_allocation_model(arena, old_type, new_end,
                                              old_end - new_end,
                                              &out->record[out->requests++]))
            return false;
    }
    if (base > old_base) {
        if (!pei_core_record_allocation_model(arena, old_type, old_base,
                                              base - old_base,
                                              &out->record[out->requests++]))
            return false;
    }
    /* The original does not stop the update when creating a remainder fails. */
    put(record + 24, base, 8);
    put(record + 32, length, 8);
    put(record + 40, memory_type, 4);
    return true;
}
