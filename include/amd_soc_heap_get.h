#ifndef AMD_SOC_HEAP_GET_H
#define AMD_SOC_HEAP_GET_H
#include "amd_soc_heap.h"

struct amd_soc_heap_get_result {
    uint32_t locate_status;
    bool allocation_attempted;
    bool returned;
    bool output_written;
    uint32_t diagnostic_code;
    struct amd_soc_heap_result allocation;
};

/* Diagnostic invocation is observed, not executed; synthetic arena only. */
bool amd_soc_heap_get_or_allocate_model(struct pei_core_hob_arena *arena,
                                          uint32_t handle, uint32_t size,
                                          uint16_t header_tail, uint32_t *output,
                                          struct amd_soc_heap_get_result *out);
#endif
