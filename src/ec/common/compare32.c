#include "ec_compare.h"

/* PSEC24WW common CODE 0x6e7a and 0x6e90. Names inferred.
 * R0..R3 minus R4..R7, including the incoming borrow. The signed
 * entry biases both high bytes and leaves the biased RHS in R0.
 * A is the OR of the difference bytes, B the OR of the low three.
 * Model final CY, AC, OV and P; preserve other PSW bits. */
static void compare(struct ec_compare_state *s, unsigned sign_bias)
{
    unsigned borrow = s->psw >> 7;
    uint8_t low = 0;
    for (unsigned i = 3; i != 0; --i) {
        unsigned lhs = s->r[i], rhs = (unsigned)s->r[i + 4] + borrow;
        low |= (uint8_t)(lhs - rhs);
        borrow = lhs < rhs;
    }
    unsigned lhs = s->r[0] ^ sign_bias, rhs = s->r[4] ^ sign_bias;
    if (sign_bias)
        s->r[0] = (uint8_t)rhs;
    unsigned cy = lhs < rhs + borrow;
    unsigned ac = (lhs & 15u) < (rhs & 15u) + borrow;
    unsigned into7 = (lhs & 127u) < (rhs & 127u) + borrow;
    s->b = low;
    s->a = (uint8_t)(lhs - rhs - borrow) | low;
    unsigned parity = s->a;
    parity ^= parity >> 4;
    parity ^= parity >> 2;
    parity ^= parity >> 1;
    s->psw = (uint8_t)((s->psw & 0x3au) | (cy << 7) | (ac << 6) |
                       ((into7 ^ cy) << 2) | (parity & 1u));
}

void ec_u32_compare(struct ec_compare_state *s)
{
    compare(s, 0);
}

void ec_i32_compare(struct ec_compare_state *s)
{
    compare(s, 128);
}
