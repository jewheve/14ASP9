#include "pei_core_pool.h"
#include <string.h>

bool pei_core_allocate_pool_model(struct pei_core_hob_arena *arena,
                                   uint32_t size, uint32_t *output,
                                   struct pei_core_pool_result *out)
{
    if (!out || !output)
        return false;
    *out = (struct pei_core_pool_result){0};
    /* The original rejects this size without writing the output pointer. */
    if (size > UINT32_C(0xfff0)) {
        out->status = UINT32_C(0x80000009);
        return true;
    }
    struct pei_core_hob_result created;
    if (!pei_core_create_hob_model(arena, 7, size + 8, &created))
        return false;
    out->status = created.status;
    *output = created.status & UINT32_C(0x80000000) ? 0 : created.address + 8;
    out->output_written = true;
    return true;
}

bool pei_core_pool_pointer_model(struct pei_core_hob_arena *arena,
                                  uint32_t size, uint32_t *output)
{
    if (!output)
        return false;
    struct pei_core_pool_result result;
    uint32_t pointer = 0;
    if (!pei_core_allocate_pool_model(arena, size, &pointer, &result))
        return false;
    *output = result.status & UINT32_C(0x80000000) ? 0 : pointer;
    return true;
}

bool pei_core_zero_pool_model(struct pei_core_hob_arena *arena,
                               uint32_t size, uint32_t *output)
{
    if (!pei_core_pool_pointer_model(arena, size, output))
        return false;
    if (!*output || !size)
        return true;
    /* The original helper zeros requested bytes, not the alignment padding.
     * Only bounded host memory is written here. */
    if (!arena || !arena->bytes || *output < arena->base)
        return false;
    size_t offset = *output - arena->base;
    if (offset > arena->capacity || size > arena->capacity - offset)
        return false;
    memset(arena->bytes + offset, 0, size);
    return true;
}

/* The synthetic context replaces the original IDT-mediated table lookup;
 * both wrappers forward the service's return status and effects unchanged. */
bool pei_core_allocate_pages_wrapper_model(uint8_t *state, size_t state_bytes,
                                            struct pei_core_hob_arena *arena,
                                            uint32_t memory_type, uint32_t pages,
                                            uint64_t *output,
                                            struct pei_core_pages_result *out)
{
    return pei_core_allocate_pages_model(state, state_bytes, arena,
                                          memory_type, pages, output, out);
}

bool pei_core_free_pages_wrapper_model(uint8_t *state, size_t state_bytes,
                                        struct pei_core_hob_arena *arena,
                                        uint64_t base, uint32_t pages,
                                        struct pei_core_free_result *out)
{
    return pei_core_free_pages_model(state, state_bytes, arena, base, pages, out);
}
