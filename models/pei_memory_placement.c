#include "pei_memory_placement.h"

#include <string.h>

static void resource(struct pei_placement_result *result, uint64_t failure_mask,
                     uint32_t type, uint32_t attributes, uint64_t base, uint64_t length)
{
    uint32_t index = result->resource_count++;
    result->resources[index] = (struct pei_resource_projection){
        base, length, type, attributes, !(failure_mask & (UINT64_C(1) << index))
    };
}

uint32_t pei_memory_placement_model(const struct pei_placement_input *input,
                                     const uint8_t *memory_type_hobs,
                                     struct pei_placement_result *result)
{
    memset(result, 0, sizeof(*result));
    uint64_t selected_base = input->selection.largest_low.base;
    uint64_t selected_length = input->selection.largest_low.length;
    uint64_t failures = input->failed_resource_mask;

    if (input->platform_word & UINT32_C(0x40000)) {
        uint32_t size = (input->platform_word & UINT32_C(0xfffe)) << 17;
        uint64_t start = (selected_base + selected_length - size) &
                         ~((uint64_t)size - 1);
        result->platform_length = size;
        result->platform_base = start;
        resource(result, failures, 5, 0x2400, start, size);

        /* The original replaces the stored length word pair with this
         * aligned address. Keep the observed arithmetic in this model. */
        selected_length = start;
    }

    result->budget = pei_memory_budget_model(memory_type_hobs, input->boot_status,
                                              input->boot_mode, &result->boot_mode_queried);
    result->install_base = selected_base + selected_length - input->reservation_size;
    result->install_length = input->reservation_size - result->budget;
    uint64_t low_length = selected_length - input->reservation_size - UINT64_C(0x100000);

    if (input->selector == 0x12) {
        result->layout_requested = true;
        result->layout_input_base = 0x100000;
        result->layout_input_length = (uint32_t)low_length - (uint32_t)input->reservation_size;
        result->layout_output_base = input->layout_output_base;
        result->layout_output_length = input->layout_output_length;
        result->layout_interface_retained = input->layout_status == 0;
    }

    resource(result, failures, 0, 0x3c03, 0, 0xa0000);
    resource(result, failures, 5, 0, 0xa0000, 0x60000);
    resource(result, failures, 0, 0x3c07, 0x100000, low_length);
    resource(result, failures, 0, 0x3c07, result->install_base, input->reservation_size);
    resource(result, failures, 5, 0x2400, result->platform_base, result->platform_length);

    const uint32_t types[4] = {0, 5, 1, 5};
    const uint32_t attrs[4] = {0x3c07, 0, 0x407, 0};
    for (unsigned group = 0; group < 4; ++group) {
        for (unsigned i = 0; i < input->selection.counts[group]; ++i) {
            const struct pei_memory_range *row = &input->selection.groups[group][i];
            resource(result, failures, types[group], attrs[group], row->base, row->length);
        }
    }
    return input->install_status;
}
