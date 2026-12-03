#include "amd_soc_sci2.h"
#include "apob_hob_build.h"
#include <string.h>

#define SCI2_SIGNATURE UINT32_C(0x32494353)
#define HEADER_MIN 0x34u

static const uint8_t sci2_guid[16] = {
    0x00, 0xe6, 0x65, 0x46, 0xe6, 0xb1, 0xe6, 0x40,
    0x89, 0x10, 0x53, 0x27, 0x29, 0x75, 0x28, 0x54
};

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

bool amd_soc_sci2_create_model(struct pei_core_hob_arena *arena,
                                struct amd_soc_sci2_create_result *out)
{
    if (!out)
        return false;
    *out = (struct amd_soc_sci2_create_result){0};
    struct pei_core_hob_result created;
    if (!pei_core_create_hob_model(arena, 4, AMD_SOC_SCI2_BYTES + 24, &created))
        return false;
    out->service_status = created.status;
    out->service_address = created.address;
    if (created.status & UINT32_C(0x80000000)) {
        out->status = UINT32_C(0x80000009);
        return true;
    }
    if (!arena || !arena->bytes || created.address < arena->base ||
        created.address > UINT32_MAX - 24)
        return false;
    size_t offset = created.address - arena->base;
    if (offset > arena->capacity || arena->capacity - offset < AMD_SOC_SCI2_BYTES + 24)
        return false;
    uint8_t *record = arena->bytes + offset;
    struct apob_hob_service service = {created.status, true, record, AMD_SOC_SCI2_BYTES + 24};
    struct apob_hob_build_result built;
    if (!apob_build_guid_hob_model(&service, sci2_guid, AMD_SOC_SCI2_BYTES, &built) ||
        !built.returned_pointer || built.result_offset != 24)
        return false;
    uint8_t *t = record + 24;
    memset(t, 0, AMD_SOC_SCI2_BYTES);
    put32(t, SCI2_SIGNATURE);
    put32(t + 4, AMD_SOC_SCI2_BYTES);
    put32(t + 8, 1);
    put32(t + 0xc, 2);
    put32(t + 0x10, 8);
    put32(t + 0x1c, 0x5c);
    put32(t + 0x20, 1);
    put32(t + 0x24, 0x5d);
    put32(t + 0x28, 2);
    put32(t + 0x2c, 0x5f);
    put32(t + 0x30, 0x70);
    out->payload_address = created.address + 24;
    out->query_requested = true;
    return true;
}

bool amd_soc_sci2_index_model(const uint8_t *table, size_t table_bytes,
                               uint32_t a, uint32_t b, uint32_t c,
                               uint32_t *index)
{
    if (!table || table_bytes < HEADER_MIN || !index)
        return false;
    uint32_t na = get32(table + 8), nb = get32(table + 12), nc = get32(table + 16);
    *index = UINT32_MAX;
    if (get32(table) == SCI2_SIGNATURE && a < na && b < nb && c < nc)
        *index = (a * nb + b) * nc + c;
    return true;
}

bool amd_soc_sci2_record_model(const uint8_t *table, size_t table_bytes,
                                uint32_t table_address, uint32_t a,
                                uint32_t b, uint32_t c, uint32_t *address)
{
    uint32_t index;
    if (!address || !amd_soc_sci2_index_model(table, table_bytes, a, b, c, &index))
        return false;
    *address = 0;
    if (index != UINT32_MAX) {
        uint32_t offset = index * UINT32_C(7);
        if (offset < get32(table + 0x30))
            *address = table_address + get32(table + 0x2c) + offset;
    }
    return true;
}

static bool bitmap_bounds(uint32_t offset, uint32_t limit, uint32_t count,
                           uint32_t records)
{
    uint32_t last = count ? (count - 1) >> 3 : 0;
    if (last > limit)
        last = limit;
    return offset >= HEADER_MIN && offset < records && last < records - offset;
}

static bool bit_at(const uint8_t *t, uint32_t offset, uint32_t limit,
                   uint32_t index)
{
    uint32_t byte = index >> 3;
    /* Inclusive byte-index comparison matches the original ordinary routine. */
    return byte <= limit && ((t[offset + byte] >> (index & 7)) & 1) != 0;
}

static uint8_t *record_at(uint8_t *t, size_t bytes, uint32_t a, uint32_t b, uint32_t c)
{
    uint32_t offset;
    if (!amd_soc_sci2_record_model(t, bytes, 0, a, b, c, &offset) || !offset)
        return NULL;
    return t + offset;
}

bool amd_soc_sci2_apply_model(uint8_t *t, size_t bytes,
                               const uint8_t *provider, size_t provider_bytes)
{
    if (!t || bytes < HEADER_MIN || !provider)
        return false;
    uint32_t na = get32(t + 8), nb = get32(t + 12), nc = get32(t + 16);
    uint32_t off0 = get32(t + 0x1c), lim0 = get32(t + 0x20);
    uint32_t off1 = get32(t + 0x24), lim1 = get32(t + 0x28);
    uint32_t records = get32(t + 0x2c), record_bytes = get32(t + 0x30);
    /* Host-only restrictions: ordinary nonoverlapping table regions,
     * bounded groups and complete seven-byte records. */
    if (na > 32 || nb > 2 || nc > 8 || records < HEADER_MIN ||
        records > bytes || record_bytes > bytes - records ||
        record_bytes % 7 || provider_bytes < 0x30u + na * 0x33u ||
        !bitmap_bounds(off0, lim0, na, records) ||
        !bitmap_bounds(off1, lim1, na * nb * nc, records))
        return false;
    for (uint32_t a = 0; a < na; ++a) {
        bool first = get32(t) == SCI2_SIGNATURE && bit_at(t, off0, lim0, a);
        for (uint32_t b = 0; b < nb; ++b) {
            for (uint32_t c = 0; c < nc; ++c) {
                uint8_t *r = record_at(t, bytes, a, b, c);
                if (!r)
                    continue;
                if (!first) {
                    r[0] |= 1;
                } else {
                    uint32_t index = (a * nb + b) * nc + c;
                    uint8_t bit = (uint8_t)bit_at(t, off1, lim1, index);
                    r[0] = (uint8_t)((r[0] & 0xfeu) | bit);
                }
                if (!(r[0] & 1))
                    put32(r + 1, b == 1 ? 1 : 0);
            }
        }
    }
    for (uint32_t a = 0; a < na; ++a) {
        const uint8_t *group = provider + 0x30 + a * 0x33;
        if (group[0] == 0xff)
            continue;
        for (uint32_t b = 0; b < nb; ++b) {
            const uint8_t *sub = group + 1 + b * 0x19;
            if (sub[0] == 0xff)
                continue;
            for (uint32_t c = 0; c < nc; ++c) {
                const uint8_t *row = sub + 1 + c * 3;
                if (row[0] == 0xff)
                    continue;
                uint8_t *r = record_at(t, bytes, group[0], sub[0], row[0]);
                if (r) {
                    r[0] |= 2;
                    if (row[2])
                        r[0] |= 4;
                }
            }
        }
    }
    return true;
}
