#ifndef APOB_HOB_BUILD_H
#define APOB_HOB_BUILD_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Host fixture for the PEI CreateHob service. The service owns the HOB
 * header. The recovered helpers change only the selected record body. */
struct apob_hob_service {
    uint32_t status;
    bool pointer_present;
    uint8_t *record;
    size_t capacity;
};
struct apob_hob_build_result {
    uint32_t request_type;
    uint32_t request_length;
    uint32_t result_offset;
    bool returned_pointer;
};
/* False is a host fixture bounds error, not an original EFI status. */
bool apob_build_guid_hob_model(const struct apob_hob_service *service,
                               const uint8_t guid[16], uint32_t size,
                               struct apob_hob_build_result *out);
bool apob_build_allocation_hob_model(const struct apob_hob_service *service,
                                     uint64_t address, uint64_t length,
                                     struct apob_hob_build_result *out);
#endif
