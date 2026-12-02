#ifndef PEI_CORE_ALLOCATION_H
#define PEI_CORE_ALLOCATION_H
#include "pei_core_hob.h"

enum pei_core_record_route {
    PEI_CORE_RECORD_FAILED = 0,
    PEI_CORE_RECORD_REUSED = 1,
    PEI_CORE_RECORD_CREATED = 2
};

/* Host observation of record creation; not the original void helper's ABI. */
struct pei_core_record_result {
    uint32_t route;
    uint32_t address;
    uint32_t create_status;
};

struct pei_core_split_result {
    size_t requests;
    struct pei_core_record_result record[2];
};

/* Bounded synthetic HOB arena. False denotes rejected host inputs;
 * native CreateHob failures are retained in the projected result. */
bool pei_core_record_allocation_model(struct pei_core_hob_arena *arena,
                                      uint32_t memory_type,
                                      uint64_t base, uint64_t length,
                                      struct pei_core_record_result *out);
bool pei_core_split_allocation_model(struct pei_core_hob_arena *arena,
                                     uint32_t record_address,
                                     uint32_t memory_type,
                                     uint64_t base, uint64_t length,
                                     struct pei_core_split_result *out);
#endif
