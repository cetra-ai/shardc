#define _GNU_SOURCE
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>

static uint64_t det_state = 0x243f6a8885a308d3ULL;

static uint64_t next_u64(void) {
    uint64_t x = __atomic_fetch_add(&det_state, 0x9e3779b97f4a7c15ULL, __ATOMIC_RELAXED);
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

ssize_t getrandom(void *buf, size_t buflen, unsigned int flags) {
    (void)flags;
    uint8_t *p = (uint8_t *)buf;
    size_t i = 0;
    while (i < buflen) {
        uint64_t v = next_u64();
        size_t chunk = (buflen - i < 8) ? (buflen - i) : 8;
        memcpy(p + i, &v, chunk);
        i += chunk;
    }
    return (ssize_t)buflen;
}
