#ifndef AMD_SOC_SCI2_H
#define AMD_SOC_SCI2_H
#include "pei_core_hob.h"

#define AMD_SOC_SCI2_BYTES 207
struct amd_soc_sci2_create_result {
    uint32_t status;
    uint32_t service_status;
    uint32_t service_address;
    uint32_t payload_address;
    bool query_requested;
};

/* The creation slice stops at the first provider query. */
bool amd_soc_sci2_create_model(struct pei_core_hob_arena *arena,
                                struct amd_soc_sci2_create_result *out);
/* Numeric index/address projections preserve original 32-bit arithmetic. */
bool amd_soc_sci2_index_model(const uint8_t *table, size_t table_bytes,
                               uint32_t a, uint32_t b, uint32_t c,
                               uint32_t *index);
bool amd_soc_sci2_record_model(const uint8_t *table, size_t table_bytes,
                                uint32_t table_address, uint32_t a,
                                uint32_t b, uint32_t c, uint32_t *address);
/* Ordinary initialized table and separately supplied synthetic provider bytes. */
bool amd_soc_sci2_apply_model(uint8_t *table, size_t table_bytes,
                               const uint8_t *provider, size_t provider_bytes);
#endif
