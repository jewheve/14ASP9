#include "pei_core_hob.h"

static uint64_t get64(const uint8_t *p)
{
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i)
        value |= (uint64_t)p[i] << (8 * i);
    return value;
}

static void put(uint8_t *p, uint64_t value, unsigned size)
{
    for (unsigned i = 0; i < size; ++i)
        p[i] = (uint8_t)(value >> (8 * i));
}

static uint8_t *span(struct pei_core_hob_arena *arena, uint32_t address,
                     size_t length)
{
    if (!arena->bytes || address < arena->base)
        return 0;
    size_t offset = (size_t)(address - arena->base);
    if (offset > arena->capacity || length > arena->capacity - offset)
        return 0;
    return arena->bytes + offset;
}

static void header(uint8_t *p, uint32_t type, uint32_t length)
{
    put(p, type, 2);
    put(p + 2, length, 2);
    put(p + 4, 0, 4);
}

bool pei_core_get_hob_list_model(const struct pei_core_hob_arena *arena,
                                 struct pei_core_hob_result *out)
{
    if (!arena || !out)
        return false;
    *out = (struct pei_core_hob_result){0, arena->list};
    return true;
}

bool pei_core_create_hob_model(struct pei_core_hob_arena *arena,
                               uint32_t type, uint32_t length,
                               struct pei_core_hob_result *out)
{
    if (!arena || !out)
        return false;
    uint8_t *handoff = span(arena, arena->list, 56);
    if (!handoff)
        return false;
    *out = (struct pei_core_hob_result){0, arena->list};
    /* The original first checks the low 16-bit length. */
    if ((length & UINT32_C(0xffff)) > UINT32_C(0xfff8)) {
        out->status = UINT32_C(0x80000002);
        return true;
    }
    uint32_t aligned = (length + UINT32_C(7)) & UINT32_C(0xfff8);
    uint64_t available = get64(handoff + 32) - get64(handoff + 40);
    if (available < aligned) {
        out->status = UINT32_C(0x80000009);
        return true;
    }
    uint32_t end = (uint32_t)get64(handoff + 48);
    /* Host-only bounds check; we do not reproduce unbounded physical writes. */
    if (end < arena->list || end - arena->list < 56 ||
        end > UINT32_MAX - aligned - 8)
        return false;
    uint8_t *record = span(arena, end, (size_t)aligned + 8);
    if (!record)
        return false;
    out->address = end;
    header(record, type, aligned);
    put(handoff + 48, end + aligned, 8);
    header(record + aligned, UINT32_C(0xffff), 8);
    put(handoff + 40, end + aligned + 8, 8);
    return true;
}
