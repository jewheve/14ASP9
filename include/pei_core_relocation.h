#ifndef PEI_CORE_RELOCATION_H
#define PEI_CORE_RELOCATION_H
#include "pei_core_memory.h"

/* Bounded ordinary-memory projections of the post-copy PHIT slice and
 * allocation-HOB relocation helper. False is a host bounds rejection.
 * updated is an observed record count, not a firmware return value. */
bool pei_core_update_phit_model(const uint8_t *state, size_t state_bytes,
                                struct pei_core_hob_arena *arena);
bool pei_core_relocate_allocation_hobs_model(const uint8_t *state,
                                             size_t state_bytes,
                                             struct pei_core_hob_arena *arena,
                                             size_t *updated);
#endif
