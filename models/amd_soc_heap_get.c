#include "amd_soc_heap_get.h"

static uint32_t get32(const uint8_t *p)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i)
        value |= (uint32_t)p[i] << (8 * i);
    return value;
}

static void put32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        p[i] = (uint8_t)(value >> (8 * i));
}

bool amd_soc_heap_get_or_allocate_model(struct pei_core_hob_arena *arena,
                                          uint32_t handle, uint32_t size,
                                          uint16_t header_tail, uint32_t *output,
                                          struct amd_soc_heap_get_result *out)
{
    if (!output || !out)
        return false;
    *out = (struct amd_soc_heap_get_result){0};
    uint8_t locate[12] = {0};
    put32(locate, handle);
    if (!amd_soc_heap_locate_model(arena, locate, sizeof locate, &out->locate_status))
        return false;
    uint32_t address;
    if (!out->locate_status) {
        /* The original returns the current pointer without comparing sizes. */
        address = get32(locate + 8);
    } else {
        uint8_t request[13] = {0};
        put32(request, size);
        put32(request + 4, handle);
        request[8] = 7;
        out->allocation_attempted = true;
        if (!amd_soc_heap_allocate_model(arena, request, sizeof request,
                                          header_tail, &out->allocation))
            return false;
        if (out->allocation.status) {
            out->diagnostic_code = UINT32_C(0x70276);
            return true;
        }
        address = get32(request + 9);
    }
    *output = address;
    out->output_written = true;
    out->returned = true;
    return true;
}
