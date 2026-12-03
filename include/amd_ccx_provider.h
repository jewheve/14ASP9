#ifndef AMD_CCX_PROVIDER_H
#define AMD_CCX_PROVIDER_H
#include <stdbool.h>
#include <stdint.h>

/* Explicit response boundary: the out pointer is supplied by the fixture. */
struct amd_ccx_ppi_reply {
    uint32_t status, interface_value;
    bool output_written;
};
struct amd_ccx_lookup_result {
    uint32_t status, accumulated, saved_accumulated, first, second, calls;
    bool diagnostic, error_exit;
};
bool amd_ccx_accumulate_lookup_model(uint32_t accumulated, uint32_t saved,
    uint32_t initial, const struct amd_ccx_ppi_reply *reply,
    struct amd_ccx_lookup_result *out);
bool amd_ccx_pair_lookup_model(uint32_t first_initial, uint32_t second_initial,
    const struct amd_ccx_ppi_reply *first, const struct amd_ccx_ppi_reply *second,
    struct amd_ccx_lookup_result *out);
#endif
