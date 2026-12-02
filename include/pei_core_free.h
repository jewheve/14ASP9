#ifndef PEI_CORE_FREE_H
#define PEI_CORE_FREE_H
#include "pei_core_allocation.h"
#include "pei_core_memory.h"

struct pei_core_free_result {
    uint32_t status;
    uint32_t selected_record;
    size_t reclaimed_records;
    struct pei_core_split_result split;
};

/* Synthetic HOB descriptions only; no physical memory is accessed. */
bool pei_core_reclaim_top_model(uint8_t *state, size_t state_bytes,
                                struct pei_core_hob_arena *arena,
                                uint32_t record_address, size_t *reclaimed);
bool pei_core_free_pages_model(uint8_t *state, size_t state_bytes,
                               struct pei_core_hob_arena *arena,
                               uint64_t base, uint32_t pages,
                               struct pei_core_free_result *out);
#endif
