#ifndef PEI_CORE_ALIGNED_H
#define PEI_CORE_ALIGNED_H
#include "pei_core_pool.h"
struct pei_core_release_event {
    uint64_t base;
    uint32_t pages, status;
};
struct pei_core_aligned_result {
    uint32_t address, requested_pages, allocate_status, release_count;
    bool allocation_attempted;
    struct pei_core_release_event releases[2];
};
bool pei_core_aligned_pages_model(uint8_t *state, size_t state_bytes,
                                  struct pei_core_hob_arena *arena,
                                  uint32_t pages, uint32_t alignment,
                                  struct pei_core_aligned_result *out);
#endif
