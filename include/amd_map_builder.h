#ifndef AMD_MAP_BUILDER_H
#define AMD_MAP_BUILDER_H

#include <stdbool.h>
#include <stdint.h>

/* Host representation of selected 24-byte range fields. */
struct amd_map_range {
    uint64_t base;
    uint64_t length;
    uint32_t type;
};

/* Names derived from the original diagnostic labels. */
enum amd_map_type {
    AMD_MAP_AVAILABLE = 1,
    AMD_MAP_UMA = 2,
    AMD_MAP_MMIO = 3,
    AMD_MAP_RESERVED = 4,
    AMD_MAP_RESERVED_SMU = 9,
    AMD_MAP_RESERVED_ABL = 11,
};

#define AMD_MAP_CAPACITY 20

struct amd_map_input {
    uint32_t locate_status;
    uint32_t provider_status;
    bool records_present;
    bool pcd_flag;
    bool create_available;
    bool copy_returns_pointer;
    uint32_t count;
    uint64_t top;
    uint8_t metadata[20];
    struct amd_map_range ranges[8];
};

struct amd_map_result {
    uint32_t count;
    uint32_t payload_length;
    uint32_t pcd_reads;
    uint32_t zero_length_diagnostics;
    bool request_hob;
    bool copy_payload;
    uint8_t header[22];
    struct amd_map_range ranges[AMD_MAP_CAPACITY];
};

/* Complete sorted, nonoverlapping synthetic ranges, at most eight inputs.
 * Address arithmetic is within the represented 64-bit memory range. */
uint32_t amd_map_builder_model(const struct amd_map_input *input,
                               struct amd_map_result *result);

#endif
