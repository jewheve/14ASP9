#include "amd_soc_sci2_full.h"

static uint32_t get32(const uint8_t *p)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i)
        value |= (uint32_t)p[i] << (8 * i);
    return value;
}
static void put32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i)
        p[i] = (uint8_t)(value >> (8 * i));
}

static bool failed(uint32_t status)
{
    return (status & UINT32_C(0x80000000)) != 0;
}

bool amd_soc_sci2_full_model(struct pei_core_hob_arena *arena,
                              const struct amd_soc_apob_blob *blob,
                              const struct amd_soc_sci2_provider *provider,
                              struct amd_soc_sci2_full_result *out)
{
    if (!out || !provider)
        return false;
    *out = (struct amd_soc_sci2_full_result){0};
    if (!amd_soc_sci2_create_model(arena, &out->creation))
        return false;
    if (!out->creation.query_requested) {
        out->status = out->creation.status;
        return true;
    }
    if (!amd_soc_apob_select_model(arena, blob, 3, 3, 0, &out->selected,
                                    &out->selection_status, &out->query))
        return false;
    /* The original does not branch on selection status here. */
    out->locate_called = true;
    if (failed(provider->locate_status)) {
        out->status = provider->locate_status;
        return true;
    }
    out->extended_called = true;
    uint32_t first, second_bytes;
    const uint8_t *second;
    bool flag;
    if (!failed(provider->extended_status)) {
        if (provider->extended_flag_count > 16)
            return false;
        first = provider->extended_first;
        second = provider->extended_second;
        second_bytes = provider->extended_second_length < 2 ?
                       provider->extended_second_length : 2;
        flag = provider->extended_flags[0] != 0;
        for (uint32_t i = 0; i < provider->extended_flag_count; ++i)
            flag = flag || provider->extended_flags[i] != 0;
    } else {
        out->legacy_called = true;
        if (failed(provider->legacy_status)) {
            out->status = UINT32_C(0x80000007);
            return true;
        }
        first = provider->legacy_first;
        second = provider->legacy_second;
        /* The original uses the fixed table extent, not the reported length. */
        second_bytes = 2;
        flag = provider->legacy_flag != 0;
    }
    /* Host-only guards for the later reads; a failed original selection is
     * not treated as recovered safe behavior on the data-processing path. */
    if (failed(out->selection_status) || !out->selected || !blob ||
        !blob->bytes || out->selected < blob->address ||
        !arena || !arena->bytes || out->creation.payload_address < arena->base)
        return false;
    size_t src = out->selected - blob->address;
    if (src > blob->capacity || blob->capacity - src < 16)
        return false;
    const uint8_t *record = blob->bytes + src;
    uint32_t length = get32(record + 12);
    if (length < 0x63 || length > blob->capacity - src)
        return false;
    size_t dst = out->creation.payload_address - arena->base;
    if (dst > arena->capacity || AMD_SOC_SCI2_BYTES > arena->capacity - dst)
        return false;
    uint8_t *table = arena->bytes + dst;
    table[0x5c] = (uint8_t)first;
    for (uint32_t i = 0; i < second_bytes; ++i)
        table[0x5d + i] = second[i];
    out->first_copy_bytes = 1;
    out->second_copy_bytes = second_bytes;
    put32(table + 0x14, flag ? 1 : 0);
    put32(table + 0x18, record[0x34] ? 1 : 0);
    return amd_soc_sci2_apply_model(table, AMD_SOC_SCI2_BYTES, record, length);
}
