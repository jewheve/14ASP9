#ifndef PEI_MEMORY_PLACEMENT_H
#define PEI_MEMORY_PLACEMENT_H

#include "pei_memory_selection.h"

struct pei_placement_input {
    struct pei_memory_selection selection;
    uint64_t reservation_size;
    uint64_t failed_resource_mask;
    uint32_t platform_word;
    uint32_t selector;
    uint32_t boot_status;
    uint32_t boot_mode;
    uint32_t layout_status;
    uint32_t layout_output_base;
    uint32_t layout_output_length;
    uint32_t install_status;
};

struct pei_resource_projection {
    uint64_t base;
    uint64_t length;
    uint32_t type;
    uint32_t attributes;
    bool created;
};

#define PEI_RESOURCE_CAPACITY 40

struct pei_placement_result {
    uint64_t install_base;
    uint64_t install_length;
    uint64_t platform_base;
    uint32_t platform_length;
    uint32_t budget;
    uint32_t layout_input_base;
    uint32_t layout_input_length;
    uint32_t layout_output_base;
    uint32_t layout_output_length;
    bool layout_requested;
    bool layout_interface_retained;
    bool boot_mode_queried;
    uint32_t resource_count;
    struct pei_resource_projection resources[PEI_RESOURCE_CAPACITY];
};

/* Offline projection with valid synthetic PPI pointers/results and a
 * selection whose four category counts satisfy the prior model's contract.
 * The original service effects are represented as recorded requests. */
uint32_t pei_memory_placement_model(const struct pei_placement_input *input,
                                     const uint8_t *memory_type_hobs,
                                     struct pei_placement_result *result);

#endif
