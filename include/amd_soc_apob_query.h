#ifndef AMD_SOC_APOB_QUERY_H
#define AMD_SOC_APOB_QUERY_H
#include "pei_core_hob.h"

#define AMD_SOC_APOB_MAX_MATCHES 256u
#define AMD_SOC_APOB_MAX_EVENTS 272u
struct amd_soc_apob_trace {
    uint32_t event_count;
    uint32_t events[AMD_SOC_APOB_MAX_EVENTS];
    uint32_t hob_calls;
    bool global_written;
    uint32_t global_value;
};

/* Ordinary synthetic APOB mapping; native physical pointers are never used. */
struct amd_soc_apob_blob {
    const uint8_t *bytes;
    size_t capacity;
    uint32_t address;
};

/* A null payload output models the original diagnostic-only null argument. */
bool amd_soc_apob_hob_get_model(const struct pei_core_hob_arena *arena,
                                 uint32_t *payload, uint32_t *status,
                                 struct amd_soc_apob_trace *trace);
bool amd_soc_apob_enumerate_model(const struct pei_core_hob_arena *arena,
                                   const struct amd_soc_apob_blob *blob,
                                   uint32_t group, uint32_t type,
                                   uint32_t *matches, size_t match_capacity,
                                   uint32_t *count, uint32_t *status,
                                   struct amd_soc_apob_trace *trace);
bool amd_soc_apob_select_model(const struct pei_core_hob_arena *arena,
                                const struct amd_soc_apob_blob *blob,
                                uint32_t group, uint32_t type, uint32_t instance,
                                uint32_t *entry, uint32_t *status,
                                struct amd_soc_apob_trace *trace);
#endif
