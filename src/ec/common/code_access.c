#include "ec_code_access.h"

static unsigned odd_parity(uint8_t v)
{
    unsigned p = v;
    p ^= p >> 4;
    p ^= p >> 2;
    p ^= p >> 1;
    return p & 1u;
}

/* Common CODE 0x6ef3/0x6f0f: MOVC, fixed DPTR, address wrap. */
static void code_load(ec_register_state *s, const uint8_t code[static 65536],
                      uint16_t dptr, unsigned first)
{
    for (unsigned i = 0; i < 4; ++i)
        s->r[first + i] = code[(uint16_t)(dptr + i)];
    s->a = s->r[first + 3];
    s->psw = (uint8_t)((s->psw & 0xfeu) | odd_parity(s->a));
}

void ec_code_load_r4(ec_register_state *s, const uint8_t code[static 65536], uint16_t dptr)
{
    code_load(s, code, dptr, 4);
}

void ec_code_load_r0(ec_register_state *s, const uint8_t code[static 65536], uint16_t dptr)
{
    code_load(s, code, dptr, 0);
}

/* Common CODE 0x6f5c: DPTR += A*B (modulo 65536).
 * A receives the new high byte and B the high byte of the product.
 * Final flags are those of ADDC on the high byte, not MUL. */
uint16_t ec_dptr_add_product(ec_register_state *s, uint16_t dptr)
{
    unsigned product = (unsigned)s->a * s->b;
    unsigned low = (dptr & 255u) + (product & 255u);
    unsigned x = dptr >> 8, y = product >> 8, carry = low >> 8;
    unsigned high = x + y + carry;
    unsigned cy = high >> 8;
    unsigned ac = ((x & 15u) + (y & 15u) + carry) >> 4;
    unsigned into7 = ((x & 127u) + (y & 127u) + carry) >> 7;
    s->a = (uint8_t)high;
    s->b = (uint8_t)y;
    s->psw = (uint8_t)((s->psw & 0x3au) | (cy << 7) | (ac << 6) |
                       ((into7 ^ cy) << 2) | odd_parity(s->a));
    return (uint16_t)((high << 8) | (low & 255u));
}
