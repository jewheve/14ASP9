#ifndef EC_COMPARE_H
#define EC_COMPARE_H

#include <stdint.h>

/* Selected register bank, accumulator, B, and PSW. No hardware access.
 * This is a host-side state projection, not the original C51 ABI. */
struct ec_compare_state { uint8_t r[8], a, b, psw; };
void ec_u32_compare(struct ec_compare_state *s);
void ec_i32_compare(struct ec_compare_state *s);

#endif
