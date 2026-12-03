#include "amd_ccx_provider.h"

bool amd_ccx_accumulate_lookup_model(uint32_t accumulated, uint32_t saved,
    uint32_t initial, const struct amd_ccx_ppi_reply *reply,
    struct amd_ccx_lookup_result *out)
{
    if (!reply || !out)
        return false;
    *out = (struct amd_ccx_lookup_result){0};
    out->status = reply->status;
    out->first = reply->output_written ? reply->interface_value : initial;
    out->calls = 1;
    out->diagnostic = reply->status != 0;
    out->accumulated = accumulated;
    out->saved_accumulated = saved;
    if (reply->status > accumulated) {
        out->accumulated = reply->status;
        out->saved_accumulated = reply->status;
    }
    return true;
}

bool amd_ccx_pair_lookup_model(uint32_t first_initial, uint32_t second_initial,
    const struct amd_ccx_ppi_reply *first, const struct amd_ccx_ppi_reply *second,
    struct amd_ccx_lookup_result *out)
{
    if (!first || !second || !out)
        return false;
    *out = (struct amd_ccx_lookup_result){0};
    out->first = first->output_written ? first->interface_value : first_initial;
    out->second = second_initial;
    out->calls = 1;
    out->status = first->status;
    if (!(first->status & UINT32_C(0x80000000))) {
        out->calls = 2;
        out->status = second->status;
        if (second->output_written)
            out->second = second->interface_value;
    }
    out->error_exit = (out->status & UINT32_C(0x80000000)) != 0;
    return true;
}
