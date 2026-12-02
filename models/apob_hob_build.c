#include "apob_hob_build.h"
#include <string.h>

static bool available(const struct apob_hob_service *service)
{
    return (service->status & UINT32_C(0x80000000)) == 0 &&
           service->pointer_present;
}

static void put64(uint8_t *p, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i)
        p[i] = (uint8_t)(value >> (i * 8));
}

bool apob_build_guid_hob_model(const struct apob_hob_service *service,
                               const uint8_t guid[16], uint32_t size,
                               struct apob_hob_build_result *out)
{
    if (!service || !out)
        return false;
    *out = (struct apob_hob_build_result){.request_type = 4,
                                         .request_length = size + UINT32_C(24)};
    if (!available(service))
        return true;
    if (!service->record || service->capacity < 24 || !guid)
        return false;
    memcpy(service->record + 8, guid, 16);
    out->result_offset = 24;
    out->returned_pointer = true;
    return true;
}

bool apob_build_allocation_hob_model(const struct apob_hob_service *service,
                                     uint64_t address, uint64_t length,
                                     struct apob_hob_build_result *out)
{
    if (!service || !out)
        return false;
    *out = (struct apob_hob_build_result){.request_type = 2, .request_length = 48};
    if (!available(service))
        return true;
    if (!service->record || service->capacity < 48)
        return false;
    memset(service->record + 8, 0, 16);
    put64(service->record + 24, address);
    put64(service->record + 32, length);
    memset(service->record + 40, 0, 8);
    service->record[40] = 10; /* EfiACPIMemoryNVS */
    out->result_offset = 44; /* return of the final zero helper */
    out->returned_pointer = true;
    return true;
}
