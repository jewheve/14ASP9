#ifndef PEI_CORE_PHIT_H
#define PEI_CORE_PHIT_H
#include "pei_core_hob.h"
/* Bounded host projection of the cold-entry PHIT initialization slice.
 * The synthetic list address and size are values, not physical accesses. */
bool pei_core_init_phit_model(struct pei_core_hob_arena *arena, uint32_t size);
#endif
