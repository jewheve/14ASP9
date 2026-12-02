#include "pei_core_aligned.h"

static uint32_t round_pages(uint32_t bytes)
{
    return (bytes >> 12) + (uint32_t)((bytes & UINT32_C(0xfff)) != 0);
}

static bool release(uint8_t *state, size_t state_bytes,
                    struct pei_core_hob_arena *arena, uint64_t base,
                    uint32_t pages, struct pei_core_aligned_result *out)
{
    struct pei_core_free_result result;
    if (!pei_core_free_pages_wrapper_model(state, state_bytes, arena, base, pages, &result))
        return false;
    out->releases[out->release_count++] =
        (struct pei_core_release_event){base, pages, result.status};
    return true;
}

bool pei_core_aligned_pages_model(uint8_t *state, size_t state_bytes,
                                  struct pei_core_hob_arena *arena,
                                  uint32_t pages, uint32_t alignment,
                                  struct pei_core_aligned_result *out)
{
    if (!out)
        return false;
    *out = (struct pei_core_aligned_result){0};
    if (!pages)
        return true;
    uint32_t total = pages;
    if (alignment > 4096)
        total += round_pages(alignment);
    out->allocation_attempted = true;
    out->requested_pages = total;
    uint64_t allocation = 0;
    struct pei_core_pages_result result;
    if (!pei_core_allocate_pages_wrapper_model(state, state_bytes, arena, 4, total,
                                                &allocation, &result))
        return false;
    out->allocate_status = result.status;
    if (result.status & UINT32_C(0x80000000))
        return true;
    uint32_t low = (uint32_t)allocation;
    if (alignment <= 4096) {
        out->address = low;
        return true;
    }
    uint32_t mask = alignment - 1;
    uint32_t aligned = (low + mask) & ~mask;
    uint32_t leading = round_pages(aligned - low);
    if (leading && !release(state, state_bytes, arena, allocation, leading, out))
        return false;
    /* The original trailing release uses only the low word, with high word zero. */
    uint32_t trailing = total - leading - pages;
    uint32_t end = aligned + (pages << 12);
    if (trailing && !release(state, state_bytes, arena, end, trailing, out))
        return false;
    out->address = aligned;
    return true;
}
