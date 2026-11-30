#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
void *zero_buffer(void *, size_t);
int main(void)
{
    uint8_t actual[288], model[288];
    size_t cases = 0;
    for (size_t align = 0; align < 16; ++align) {
        for (size_t n = 0; n <= 256; ++n) {
            for (size_t i = 0; i < sizeof actual; ++i)
                actual[i] = model[i] = (uint8_t)(i * 37u + n + align);
            /* Model of the two observed REP stores, with DF=0. */
            size_t p = 8 + align;
            for (size_t q = 0; q < n / 8; ++q)
                for (size_t k = 0; k < 8; ++k) model[p++] = 0;
            for (size_t k = 0; k < n % 8; ++k) model[p++] = 0;
            assert(zero_buffer(actual + 8 + align, n) == actual + 8 + align);
            assert(memcmp(actual, model, sizeof actual) == 0);
            ++cases;
        }
    }
    printf("PASS: %zu model comparisons\n", cases);
}
