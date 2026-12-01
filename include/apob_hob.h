#ifndef APOB_HOB_H
#define APOB_HOB_H

#include <stdbool.h>
#include <stdint.h>

struct apob_handoff {
    uint64_t address;
    uint32_t size;
    uint32_t allocation_size;
    uint32_t diagnostic;
    bool request_guid_hob;
    bool copy_guid_payload;
    bool request_allocation_hob;
};

struct apob_handoff apob_hob_model(bool found, uint64_t address, uint32_t signature,
                                 uint32_t size, bool guid_hob_available);

#endif
