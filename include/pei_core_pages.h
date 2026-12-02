#ifndef PEI_CORE_PAGES_H
#define PEI_CORE_PAGES_H
#include "pei_core_allocation.h"
#include "pei_core_memory.h"

/* Host projection of the service status and actual record requests. */
struct pei_core_pages_result {
    uint32_t status;
    bool output_written;
    bool fallback_used;
    size_t merge_passes;
    size_t merged_records;
    size_t record_requests;
    struct pei_core_record_result record[2];
};

bool pei_core_merge_conventional_model(struct pei_core_hob_arena *arena,
                                        size_t *merged);
bool pei_core_allocate_from_hobs_model(struct pei_core_hob_arena *arena,
                                         uint32_t memory_type, uint32_t pages,
                                         uint64_t *output,
                                         struct pei_core_pages_result *out);
bool pei_core_allocate_pages_model(uint8_t *state, size_t state_bytes,
                                     struct pei_core_hob_arena *arena,
                                     uint32_t memory_type, uint32_t pages,
                                     uint64_t *output,
                                     struct pei_core_pages_result *out);
#endif
