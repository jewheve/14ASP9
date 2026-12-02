#include "amd_map_builder.h"

#include <string.h>

static void append_range(struct amd_map_result *result, uint64_t base,
                         uint64_t length, uint32_t type)
{
    result->ranges[result->count++] = (struct amd_map_range){base, length, type};
}

static void put32(uint8_t *p, uint32_t value)
{
    for (unsigned byte = 0; byte < 4; ++byte)
        p[byte] = (uint8_t)(value >> (byte * 8));
}

uint32_t amd_map_builder_model(const struct amd_map_input *input,
                               struct amd_map_result *result)
{
    const uint32_t not_found = UINT32_C(0x8000000e);
    memset(result, 0, sizeof(*result));
    if (input->locate_status)
        return input->locate_status;
    if (input->provider_status)
        return input->provider_status;
    if (!input->records_present)
        return not_found;

    uint64_t cursor = 0;
    bool previous_merged = false;
    for (uint32_t i = 0; i < input->count; ++i) {
        const struct amd_map_range *source = &input->ranges[i];
        if (source->base != cursor) {
            uint64_t gap = source->base - cursor;
            if (previous_merged)
                result->ranges[result->count - 1].length += gap;
            else
                append_range(result, cursor, gap, AMD_MAP_AVAILABLE);
        }
        cursor = source->base;
        previous_merged = false;
        uint32_t type;
        switch (source->type) {
        case 0:
            ++result->pcd_reads;
            type = input->pcd_flag ? AMD_MAP_UMA : AMD_MAP_AVAILABLE;
            if (!input->pcd_flag && result->count &&
                result->ranges[result->count - 1].type == AMD_MAP_AVAILABLE) {
                result->ranges[result->count - 1].length += source->length;
                previous_merged = true;
            }
            break;
        case 1: type = AMD_MAP_MMIO; break;
        case 8: type = AMD_MAP_RESERVED_SMU; break;
        case 17: type = AMD_MAP_RESERVED_ABL; break;
        default: type = AMD_MAP_RESERVED; break;
        }
        if (!previous_merged) {
            append_range(result, source->base, source->length, type);
            if (source->length == 0)
                ++result->zero_length_diagnostics;
        }
        cursor += source->length;
    }
    if (cursor < input->top)
        append_range(result, cursor, input->top - cursor, AMD_MAP_AVAILABLE);

    /* The published header has 22 bytes followed by 24-byte range records.
     * Four bytes of each original range record are not defined by the builder. */
    result->payload_length = 22u + result->count * 24u;
    put32(result->header, UINT32_C(0x110));
    result->header[4] = input->metadata[8];
    memcpy(result->header + 5, input->metadata + 10, 4);
    result->header[9] = input->metadata[0];
    memcpy(result->header + 10, input->metadata + 4, 4);
    memcpy(result->header + 14, input->metadata + 16, 4);
    put32(result->header + 18, result->count);
    result->request_hob = true;
    result->copy_payload = input->create_available;
    return input->create_available && input->copy_returns_pointer ? 0 : not_found;
}
