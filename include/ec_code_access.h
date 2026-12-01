#ifndef EC_CODE_ACCESS_H
#define EC_CODE_ACCESS_H

#include "ec_compare.h"

/* Reuse the same selected-register projection as the compare helpers. */
typedef struct ec_compare_state ec_register_state;
void ec_code_load_r4(ec_register_state *s, const uint8_t code[static 65536], uint16_t dptr);
void ec_code_load_r0(ec_register_state *s, const uint8_t code[static 65536], uint16_t dptr);
uint16_t ec_dptr_add_product(ec_register_state *s, uint16_t dptr);

#endif
