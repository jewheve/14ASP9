#ifndef APOB_WRITER_H
#define APOB_WRITER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Offline fixture only. No physical addresses are dereferenced by this model. */
struct apob_writer_input {
    uint32_t cpuid_eax;
    const uint8_t *hob_list;
    size_t hob_bytes;
    uint64_t directory_address;
    uint32_t signature;
    uint32_t lengths[5]; /* chronological synthetic header reads */
    bool directory_found;
    bool guid_available;
    bool copy_nonzero;
};

enum apob_writer_event {
    APOB_ENTRY_LOG = 1, APOB_CPUID, APOB_HOB_LIST, APOB_LOOKUP_LOG,
    APOB_DIRECTORY, APOB_MISSING_LOG, APOB_ADDRESS_LOG, APOB_SIGNATURE,
    APOB_BAD_SIGNATURE_LOG, APOB_LENGTH, APOB_ZERO_DIAGNOSTIC,
    APOB_ONES_DIAGNOSTIC, APOB_INVALID_LENGTH_LOG, APOB_GUID_REQUEST,
    APOB_COPY_REQUEST, APOB_COPY_FAILURE_LOG, APOB_ALLOCATION_LOG,
    APOB_ALLOCATION_REQUEST
};

struct apob_writer_result {
    uint32_t status;
    uint32_t existing_payload_offset;
    bool existing_hob;
    uint8_t length_reads;
    uint8_t event_count;
    uint8_t events[24];
    uint64_t copy_address;
    uint32_t copy_length;
    uint64_t allocation_address;
    uint32_t allocation_length;
};

/* False denotes an invalid bounded fixture, not a firmware return status.
 * A true result represents the writer's original zero return and projected
 * calls/fields. No actual HOB allocation or 4096-byte stack copy occurs. */
bool apob_writer_model(const struct apob_writer_input *in,
                       struct apob_writer_result *out);
#endif
