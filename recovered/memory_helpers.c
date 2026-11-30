#include <stddef.h>
#include <stdint.h>

/* Ordinary RAM only; caller supplies valid ranges. */
void *move_buffer(void *destination, const void *source, size_t n)
{
    uint8_t *d = destination;
    const uint8_t *s = source;
    if ((uintptr_t)d > (uintptr_t)s && (uintptr_t)d - (uintptr_t)s < n) {
        while (n) { --n; d[n] = s[n]; }
    } else {
        for (size_t i = 0; i < n; ++i) d[i] = s[i];
    }
    return destination;
}

/* Original reads preceding bytes when n=0; both must be readable in that case. */
int64_t compare_buffer(const void *left, const void *right, size_t n)
{
    const uint8_t *a = left, *b = right;
    if (!n) return (int64_t)a[-1] - b[-1];
    for (size_t i = 0; i < n; ++i)
        if (a[i] != b[i]) return (int64_t)a[i] - b[i];
    return 0;
}
