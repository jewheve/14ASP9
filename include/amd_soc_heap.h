#ifndef AMD_SOC_HEAP_H
#define AMD_SOC_HEAP_H
#include "pei_core_hob.h"

/* Synthetic address and request buffers, not target firmware pointers.
 * Locate request: handle, size, data address (three little-endian u32s).
 * Allocate request: size, handle, persistence byte, packed data address. */
struct amd_soc_heap_result {
    uint32_t status;
    uint32_t lookup_calls;
    uint32_t create_requests;
    uint32_t create_length;
    uint32_t create_status;
    uint32_t service_address;
    uint32_t copy_bytes;
    uint32_t zero_bytes;
};
bool amd_soc_heap_find_model(const struct pei_core_hob_arena *arena,
                             uint32_t handle, uint32_t *payload);
bool amd_soc_heap_locate_model(const struct pei_core_hob_arena *arena,
                               uint8_t *request, size_t request_bytes,
                               uint32_t *status);
/* header_tail represents the two unassigned bytes in the synthetic header.
 * False is a host bounds failure, distinct from original return statuses. */
bool amd_soc_heap_allocate_model(struct pei_core_hob_arena *arena,
                                 uint8_t *request, size_t request_bytes,
                                 uint16_t header_tail,
                                 struct amd_soc_heap_result *out);
#endif
