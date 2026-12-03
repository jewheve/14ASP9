#include "amd_soc_apob_query.h"
#include "pei_core_guid.h"

#define NOT_FOUND UINT32_C(0x8000000e)
#define UNSUPPORTED UINT32_C(0x80000003)
#define APOB_SIGNATURE UINT32_C(0x424f5041)

static const uint8_t apob_guid[16] = {
    0xf3, 0x74, 0xb1, 0x30, 0x12, 0x77, 0xca, 0x4c,
    0xbd, 0x13, 0xd0, 0xb8, 0xa8, 0x80, 0x19, 0x97
};

static uint32_t get32(const uint8_t *p)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i)
        value |= (uint32_t)p[i] << (8 * i);
    return value;
}

static bool event(struct amd_soc_apob_trace *trace, uint32_t code)
{
    if (trace->event_count >= AMD_SOC_APOB_MAX_EVENTS)
        return false;
    trace->events[trace->event_count++] = code;
    return true;
}

static const uint8_t *span(const struct pei_core_hob_arena *arena,
                            uint32_t address, size_t length)
{
    if (!arena || !arena->bytes || address < arena->base)
        return NULL;
    size_t offset = address - arena->base;
    if (offset > arena->capacity || length > arena->capacity - offset)
        return NULL;
    return arena->bytes + offset;
}

static bool get_hob(const struct pei_core_hob_arena *arena, uint32_t *payload,
                    uint32_t *status, struct amd_soc_apob_trace *trace)
{
    *status = UNSUPPORTED;
    if (!payload)
        return event(trace, UINT32_C(0x20320051));
    uint32_t record;
    ++trace->hob_calls;
    if (!pei_core_find_guid_model(arena, apob_guid, &record))
        return false;
    *payload = record ? record + 24 : 0;
    if (record)
        *status = 0;
    return true;
}

bool amd_soc_apob_hob_get_model(const struct pei_core_hob_arena *arena,
                                 uint32_t *payload, uint32_t *status,
                                 struct amd_soc_apob_trace *trace)
{
    if (!status || !trace)
        return false;
    *trace = (struct amd_soc_apob_trace){0};
    return get_hob(arena, payload, status, trace);
}

static bool collect(const struct pei_core_hob_arena *arena,
                    const struct amd_soc_apob_blob *blob,
                    uint32_t group, uint32_t type, uint32_t *matches,
                    uint32_t *count, uint32_t *status,
                    struct amd_soc_apob_trace *trace)
{
    *count = 0;
    if (!event(trace, UINT32_C(0x09bda0ec)))
        return false;
    uint32_t payload;
    if (!get_hob(arena, &payload, status, trace))
        return false;
    if (*status & UINT32_C(0x80000000))
        return event(trace, UINT32_C(0x09bda108));
    /* The original uses the payload's valid byte and the low address word. */
    if (payload < 24)
        return false;
    const uint8_t *record = span(arena, payload - 24, 40);
    if (!record || ((uint32_t)record[2] | ((uint32_t)record[3] << 8)) < 40)
        return false;
    if (!record[24]) {
        *status = UNSUPPORTED;
        return event(trace, UINT32_C(0x09bda12c));
    }
    if (!blob || !blob->bytes || blob->capacity < 16 ||
        blob->address != get32(record + 32))
        return false;
    if (!event(trace, UINT32_C(0x09bda150)) ||
        !event(trace, UINT32_C(0x09bda0ec)) ||
        !event(trace, UINT32_C(0x09bda188)))
        return false;
    const uint8_t *b = blob->bytes;
    uint32_t total = get32(b + 8);
    if (get32(b) != APOB_SIGNATURE || !total || total == UINT32_MAX) {
        *status = NOT_FOUND;
        trace->global_written = true;
        trace->global_value = 0;
        return event(trace, UINT32_C(0x09bda198));
    }
    if (get32(b + 4) < 5) {
        *status = UNSUPPORTED;
        trace->global_written = true;
        trace->global_value = 0;
        return event(trace, UINT32_C(0x09bda1c0)) &&
               event(trace, UINT32_C(0x20320161));
    }
    uint32_t pos = get32(b + 12);
    /* Host-only restrictions for the ordinary forward record walk. */
    if (total > blob->capacity || total < 16 || pos < 16 ||
        total > UINT32_MAX - blob->address)
        return false;
    while (pos < total) {
        if (total - pos < 16)
            return false;
        const uint8_t *r = b + pos;
        uint32_t length = get32(r + 12);
        if (length < 16 || length > total - pos)
            return false;
        if (get32(r) == group && get32(r + 4) == type) {
            if (*count >= AMD_SOC_APOB_MAX_MATCHES ||
                !event(trace, UINT32_C(0x09bda1e0)))
                return false;
            matches[(*count)++] = blob->address + pos;
        }
        pos += length;
    }
    if (!event(trace, UINT32_C(0x09bda1f4)))
        return false;
    if (!*count) {
        *status = NOT_FOUND;
        return event(trace, UINT32_C(0x09bda210));
    }
    *status = 0;
    return true;
}

bool amd_soc_apob_enumerate_model(const struct pei_core_hob_arena *arena,
                                   const struct amd_soc_apob_blob *blob,
                                   uint32_t group, uint32_t type,
                                   uint32_t *matches, size_t match_capacity,
                                   uint32_t *count, uint32_t *status,
                                   struct amd_soc_apob_trace *trace)
{
    if (!matches || !match_capacity || !count || !status || !trace)
        return false;
    uint32_t local[AMD_SOC_APOB_MAX_MATCHES], n, result;
    struct amd_soc_apob_trace t = {0};
    if (!collect(arena, blob, group, type, local, &n, &result, &t) ||
        n > match_capacity)
        return false;
    matches[0] = 0;
    for (uint32_t i = 0; i < n; ++i)
        matches[i] = local[i];
    *count = n;
    *status = result;
    *trace = t;
    return true;
}

bool amd_soc_apob_select_model(const struct pei_core_hob_arena *arena,
                                const struct amd_soc_apob_blob *blob,
                                uint32_t group, uint32_t type, uint32_t instance,
                                uint32_t *entry, uint32_t *status,
                                struct amd_soc_apob_trace *trace)
{
    if (!entry || !status || !trace)
        return false;
    uint32_t matches[AMD_SOC_APOB_MAX_MATCHES], n, result;
    struct amd_soc_apob_trace t = {0};
    if (!event(&t, UINT32_C(0x09bda228)) ||
        !collect(arena, blob, group, type, matches, &n, &result, &t))
        return false;
    uint32_t selected = 0;
    *status = NOT_FOUND;
    *entry = 0;
    if ((result & UINT32_C(0x80000000)) || !n) {
        if (!event(&t, UINT32_C(0x09bda250)))
            return false;
    } else {
        uint32_t found = 0;
        for (uint32_t i = 0; i < n; ++i) {
            if (get32(blob->bytes + (matches[i] - blob->address) + 8) == instance) {
                ++found;
                selected = matches[i];
            }
        }
        if (found > 1) {
            *status = UNSUPPORTED;
            if (!event(&t, UINT32_C(0x20320241)))
                return false;
        } else if (found == 1) {
            *status = 0;
            *entry = selected;
            if (!event(&t, UINT32_C(0x09bda260)))
                return false;
        }
    }
    *trace = t;
    return true;
}
