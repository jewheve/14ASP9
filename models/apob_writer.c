#include "apob_writer.h"
#include <string.h>

static const uint8_t apob_guid[16] = {
    0xf3, 0x74, 0xb1, 0x30, 0x12, 0x77, 0xca, 0x4c,
    0xbd, 0x13, 0xd0, 0xb8, 0xa8, 0x80, 0x19, 0x97
};

static void event(struct apob_writer_result *out, enum apob_writer_event kind)
{
    out->events[out->event_count++] = (uint8_t)kind;
}

static uint16_t le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

/* Project the two original HOB scans and four-word GUID equality. Bounds
 * checks are host fixture constraints, not recovered firmware behavior. */
static bool scan_hobs(const struct apob_writer_input *in,
                      struct apob_writer_result *out)
{
    size_t pos = 0;
    while (pos <= in->hob_bytes && in->hob_bytes - pos >= 8) {
        const uint8_t *header = in->hob_list + pos;
        uint16_t type = le16(header), length = le16(header + 2);
        if (type == UINT16_MAX)
            return true;
        if (length < 8 || length > in->hob_bytes - pos)
            return false;
        if (type == 4) {
            if (length < 24)
                return false;
            if (memcmp(header + 8, apob_guid, sizeof(apob_guid)) == 0) {
                out->existing_hob = true;
                out->existing_payload_offset = (uint32_t)(pos + 24);
                return true;
            }
        }
        pos += length;
    }
    return false;
}

static uint32_t read_length(const struct apob_writer_input *in,
                            struct apob_writer_result *out)
{
    event(out, APOB_LENGTH);
    return in->lengths[out->length_reads++];
}

bool apob_writer_model(const struct apob_writer_input *in,
                       struct apob_writer_result *out)
{
    uint32_t length;
    if (!in || !out)
        return false;
    *out = (struct apob_writer_result){0};
    event(out, APOB_ENTRY_LOG);
    event(out, APOB_CPUID);
    if ((in->cpuid_eax & UINT32_C(0x0fff0f00)) == UINT32_C(0x00660f00))
        return true;

    event(out, APOB_HOB_LIST);
    if (!in->hob_list || in->hob_bytes > UINT32_MAX || !scan_hobs(in, out))
        return false;
    if (out->existing_hob)
        return true;
    event(out, APOB_LOOKUP_LOG);
    event(out, APOB_DIRECTORY);
    if (!in->directory_found) {
        event(out, APOB_MISSING_LOG);
        return true;
    }
    event(out, APOB_ADDRESS_LOG);
    event(out, APOB_SIGNATURE);
    if (in->signature != UINT32_C(0x424f5041)) {
        event(out, APOB_BAD_SIGNATURE_LOG);
        return true;
    }

    length = read_length(in, out);
    if (length == 0) {
        event(out, APOB_ZERO_DIAGNOSTIC);
        length = read_length(in, out);
    }
    if (length == UINT32_MAX) {
        event(out, APOB_ONES_DIAGNOSTIC);
        length = read_length(in, out);
    }
    if (length == 0 || length == UINT32_MAX) {
        event(out, APOB_INVALID_LENGTH_LOG);
        return true;
    }

    length = read_length(in, out);
    event(out, APOB_GUID_REQUEST);
    if (in->guid_available) {
        event(out, APOB_COPY_REQUEST);
        out->copy_address = in->directory_address;
        out->copy_length = length;
    }
    if (!in->guid_available || !in->copy_nonzero)
        event(out, APOB_COPY_FAILURE_LOG);
    event(out, APOB_ALLOCATION_LOG);
    length = read_length(in, out);
    event(out, APOB_ALLOCATION_REQUEST);
    out->allocation_address = in->directory_address;
    out->allocation_length = (length + UINT32_C(0xfff)) & UINT32_C(0xfffff000);
    return true;
}
