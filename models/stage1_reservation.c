#include "stage1_reservation.h"

#include <string.h>

static uint32_t read32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

uint32_t stage1_reservation_model(const struct stage1_reservation_input *input,
                                  const uint8_t *variable, const uint8_t *fallback,
                                  uint32_t fallback_size,
                                  struct stage1_reservation_result *result)
{
    memset(result, 0, sizeof(*result));
    result->variable_read = input->variable_locate_status == 0;
    result->fallback_used = !result->variable_read ||
                            (input->variable_status & UINT32_C(0x80000000));

    bool feature = false;
    if (input->cpuid_pcd_gate) {
        ++result->cpuid_queries;
        if (input->cpuid_max_leaf >= UINT32_C(0x80000001)) {
            ++result->cpuid_queries;
            feature = (input->cpuid_leaf_features & UINT32_C(0x4000000)) != 0;
        }
    }
    result->cpuid_contribution = feature ? UINT32_C(0x201000) : UINT32_C(0x40201000);
    result->reservation = input->boot_mode == 0x20 ? UINT32_C(0x0c000000) : UINT32_C(0x10000000);
    result->reservation += result->cpuid_contribution;

    if (!result->fallback_used) {
        for (uint32_t offset = 0; offset + 8 <= input->variable_size; offset += 8) {
            if (read32(variable + offset) > 16 ||
                (read32(variable + offset + 4) & UINT32_C(0x80000000))) {
                result->fallback_used = true;
                break;
            }
        }
    }
    const uint8_t *table = result->fallback_used ? fallback : variable;
    uint32_t size = result->fallback_used ? fallback_size : input->variable_size;
    uint32_t count = size / 8;
    for (uint32_t i = 0; i < count; ++i) {
        /* The original shifts each count in 32 bits before adding it to
         * the 64-bit reservation, and scans all complete records. */
        result->reservation += read32(table + 8u * i + 4) << 12;
    }

    bool append = read32(table + 8u * (count - 1)) != 16;
    if (append) {
        result->pool_requested = true;
        result->pool_size = size + 8;
        if (input->pool_status != 0)
            return input->pool_status;
    }
    memcpy(result->payload, table, size);
    if (append) {
        result->payload[size] = 16;
        size += 8;
    }
    result->payload_size = size;
    result->hob_requested = true;
    result->hob_created = input->hob_available;
    return result->hob_created ? 0 : UINT32_C(0x80000009);
}
