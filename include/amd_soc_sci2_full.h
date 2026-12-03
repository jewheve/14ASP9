#ifndef AMD_SOC_SCI2_FULL_H
#define AMD_SOC_SCI2_FULL_H
#include "amd_soc_sci2.h"
#include "amd_soc_apob_query.h"

/* Explicit synthetic response boundary, not a hardware/provider implementation. */
struct amd_soc_sci2_provider {
    uint32_t locate_status, extended_status, legacy_status;
    uint32_t extended_first, legacy_first;
    uint32_t extended_second_length, extended_flag_count, legacy_reported_length;
    uint8_t extended_second[2], legacy_second[2];
    uint8_t extended_flags[16], legacy_flag;
};

struct amd_soc_sci2_full_result {
    uint32_t status;
    struct amd_soc_sci2_create_result creation;
    uint32_t selection_status, selected;
    struct amd_soc_apob_trace query;
    bool locate_called, extended_called, legacy_called;
    uint32_t first_copy_bytes, second_copy_bytes;
};

bool amd_soc_sci2_full_model(struct pei_core_hob_arena *arena,
                              const struct amd_soc_apob_blob *blob,
                              const struct amd_soc_sci2_provider *provider,
                              struct amd_soc_sci2_full_result *out);
#endif
