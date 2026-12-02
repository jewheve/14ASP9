#ifndef STAGE1_RESERVATION_H
#define STAGE1_RESERVATION_H

#include <stdbool.h>
#include <stdint.h>

struct stage1_reservation_input {
    uint32_t boot_mode;
    uint32_t variable_locate_status;
    uint32_t variable_status;
    uint32_t variable_size;
    uint32_t cpuid_max_leaf;
    uint32_t cpuid_leaf_features;
    uint32_t pool_status;
    bool cpuid_pcd_gate;
    bool hob_available;
};

struct stage1_reservation_result {
    uint64_t reservation;
    uint32_t cpuid_contribution;
    uint32_t cpuid_queries;
    uint32_t pool_size;
    uint32_t payload_size;
    bool variable_read;
    bool fallback_used;
    bool pool_requested;
    bool hob_requested;
    bool hob_created;
    uint8_t payload[144];
};

/* Offline projection of complete, nonempty memory-type tables (at most
 * 136 input bytes) and initialized synthetic service responses. */
uint32_t stage1_reservation_model(const struct stage1_reservation_input *input,
                                  const uint8_t *variable, const uint8_t *fallback,
                                  uint32_t fallback_size,
                                  struct stage1_reservation_result *result);

#endif
