#ifndef PEI_CORE_POOL_H
#define PEI_CORE_POOL_H
#include "pei_core_pages.h"
#include "pei_core_free.h"

struct pei_core_pool_result {
    uint32_t status;
    bool output_written;
};

/* The output is a synthetic arena address, never a physical pointer. */
bool pei_core_allocate_pool_model(struct pei_core_hob_arena *arena,
                                   uint32_t size, uint32_t *output,
                                   struct pei_core_pool_result *out);
bool pei_core_pool_pointer_model(struct pei_core_hob_arena *arena,
                                  uint32_t size, uint32_t *output);
bool pei_core_zero_pool_model(struct pei_core_hob_arena *arena,
                               uint32_t size, uint32_t *output);
bool pei_core_allocate_pages_wrapper_model(uint8_t *state, size_t state_bytes,
                                            struct pei_core_hob_arena *arena,
                                            uint32_t memory_type, uint32_t pages,
                                            uint64_t *output,
                                            struct pei_core_pages_result *out);
bool pei_core_free_pages_wrapper_model(uint8_t *state, size_t state_bytes,
                                        struct pei_core_hob_arena *arena,
                                        uint64_t base, uint32_t pages,
                                        struct pei_core_free_result *out);
#endif
