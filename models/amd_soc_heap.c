#include "amd_soc_heap.h"
#include "pei_core_guid.h"
#include "apob_hob_build.h"
#include <string.h>

/* Exact bytes from the pinned AmdSocFp8StxKrkPei image, inferred purpose. */
static const uint8_t heap_guid[16] = {
    0x1a, 0x16, 0x7d, 0xd9, 0xcd, 0x16, 0xda, 0x4a,
    0xb9, 0xf6, 0xae, 0xc3, 0xf9, 0xfc, 0xcc, 0x2c
};

static uint32_t get(const uint8_t *p, unsigned width)
{
    uint32_t value = 0;
    for (unsigned i = 0; i < width; ++i)
        value |= (uint32_t)p[i] << (8 * i);
    return value;
}

static void put(uint8_t *p, uint32_t value, unsigned width)
{
    for (unsigned i = 0; i < width; ++i)
        p[i] = (uint8_t)(value >> (8 * i));
}

static uint8_t *span(const struct pei_core_hob_arena *arena, uint32_t address,
                     size_t bytes)
{
    if (!arena || !arena->bytes || address < arena->base)
        return NULL;
    size_t offset = address - arena->base;
    if (offset > arena->capacity || bytes > arena->capacity - offset)
        return NULL;
    return arena->bytes + offset;
}

bool amd_soc_heap_find_model(const struct pei_core_hob_arena *arena,
                             uint32_t handle, uint32_t *payload)
{
    if (!arena || !payload)
        return false;
    uint32_t start = arena->list;
    for (;;) {
        uint32_t record;
        if (!pei_core_find_guid_from_model(arena, start, heap_guid, &record))
            return false;
        if (!record) {
            *payload = 0;
            return true;
        }
        const uint8_t *h = span(arena, record, 40);
        if (!h || get(h + 2, 2) < 40 || record > UINT32_MAX - get(h + 2, 2))
            return false;
        if (get(h + 28, 4) == handle &&
            get(h + 24, 4) == UINT32_C(0x50414548) && h[37] == 1) {
            *payload = record + 24;
            return true;
        }
        start = record + get(h + 2, 2);
    }
}

bool amd_soc_heap_locate_model(const struct pei_core_hob_arena *arena,
                               uint8_t *request, size_t request_bytes,
                               uint32_t *status)
{
    if (!request || request_bytes < 12 || !status)
        return false;
    uint32_t payload;
    if (!amd_soc_heap_find_model(arena, get(request, 4), &payload))
        return false;
    uint32_t size = 0, address = 0;
    if (payload) {
        const uint8_t *h = span(arena, payload, 16);
        if (!h || payload > UINT32_MAX - 16)
            return false;
        size = get(h + 8, 4);
        address = payload + 16;
    }
    put(request + 4, size, 4);
    put(request + 8, address, 4);
    *status = payload ? 0 : 2;
    return true;
}

bool amd_soc_heap_allocate_model(struct pei_core_hob_arena *arena,
                                 uint8_t *request, size_t request_bytes,
                                 uint16_t header_tail,
                                 struct amd_soc_heap_result *out)
{
    if (!request || request_bytes < 13 || !out)
        return false;
    *out = (struct amd_soc_heap_result){0};
    uint8_t persistence = request[8];
    if (persistence < 1 || persistence > 8) {
        out->status = 1;
        return true;
    }
    uint32_t handle = get(request + 4, 4);
    uint8_t lookup[12] = {0};
    uint32_t status;
    put(lookup, handle, 4);
    out->lookup_calls = 1;
    if (!amd_soc_heap_locate_model(arena, lookup, sizeof lookup, &status))
        return false;
    if (!status) {
        out->status = 2;
        return true;
    }
    uint32_t size = get(request, 4);
    /* Host-only limit: admit the complete ordinary 16-bit HOB length range
     * and its explicit rejection boundary, not wrapped/truncated records. */
    if (size > UINT32_C(0xffd7))
        return false;
    out->create_requests = 1;
    out->create_length = size + 40;
    struct pei_core_hob_result created;
    if (!pei_core_create_hob_model(arena, 4, out->create_length, &created))
        return false;
    out->create_status = created.status;
    out->service_address = created.address;
    if (created.status & UINT32_C(0x80000000)) {
        out->status = 7;
        return true;
    }
    if (created.address > UINT32_MAX - 40)
        return false;
    uint8_t *record = span(arena, created.address, (size_t)size + 40);
    if (!record)
        return false;
    struct apob_hob_service service = {created.status, true, record, (size_t)size + 40};
    struct apob_hob_build_result built;
    if (!apob_build_guid_hob_model(&service, heap_guid, size + 16, &built) ||
        !built.returned_pointer || built.result_offset != 24 ||
        built.request_length != out->create_length)
        return false;
    uint8_t *header = record + 24;
    /* Final bytes of the original copy followed by zero-fill. The caller
     * initializes the first fourteen header bytes, not the final two.
     * Only these supplied synthetic bytes are retained from that gap. */
    put(header, UINT32_C(0x50414548), 4);
    put(header + 4, handle, 4);
    put(header + 8, size, 4);
    header[12] = persistence;
    header[13] = 1;
    put(header + 14, header_tail, 2);
    out->copy_bytes = size + 16;
    put(request + 9, created.address + 40, 4);
    if (size) {
        memset(header + 16, 0, size);
        out->zero_bytes = size;
    }
    return true;
}
