/* SPDX-License-Identifier: GPL-2.0-or-later */
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include "latx-hot-code.h"

int main(void)
{
    const uint64_t none = UINT64_MAX;
    const unsigned char first[] = { 0x83, 0xc0 };
    unsigned char second[] = { 1, 0xc3 };
    const unsigned char contiguous[] = { 0x83, 0xc0, 1, 0xc3 };
    uint64_t hash = latx_hot_code_hash(first, second, 0x1ffe, 4);
    assert(hash == latx_hot_code_hash(contiguous, NULL, 0x1000, 4));
    second[0] = 2;
    assert(hash != latx_hot_code_hash(first, second, 0x1ffe, 4));
    assert(latx_hot_code_mapping(0x1ffe, 4, 0x9ffe, 0x3000, 0x9ffe, 0x3000));
    /* Remapping either physical page must reject even identical bytes. */
    assert(!latx_hot_code_mapping(0x1ffe, 4, 0x9ffe, 0x3000, 0xaffe, 0x3000));
    assert(!latx_hot_code_mapping(0x1ffe, 4, 0x9ffe, 0x3000, 0x9ffe, 0x4000));
    assert(!latx_hot_code_mapping(0x1ffe, 4, 0x9ffe, none, 0x9ffe, none));
    assert(!latx_hot_code_mapping(0x1ffe, 4, 0x9ffe, 0x3001, 0x9ffe, 0x3001));
    assert(!latx_hot_code_mapping(0x1ffe, 4, 0x9fff, 0x3000, 0x9fff, 0x3000));
    assert(!latx_hot_code_mapping(0x1ffe, 4099, 0x9ffe, 0x3000, 0x9ffe, 0x3000));
    assert(latx_hot_code_mapping(0x1ffe, 2, 0x9ffe, none, 0x9ffe, none));
    assert(!latx_hot_code_mapping(0x1ffe, 2, 0x9ffe, 0x3000, 0x9ffe, 0x3000));
    assert(!latx_hot_code_mapping(0x1ffe, 0, 0x9ffe, none, 0x9ffe, none));
    /* All four physical-fragment intersections and exact endpoints. */
    assert(latx_hot_code_overlap(0x9ffe, 0x3000, 4, 0x9fff, none, 1));
    assert(latx_hot_code_overlap(0x9ffe, 0x3000, 4, 0x3001, none, 1));
    assert(latx_hot_code_overlap(0x9fff, none, 1, 0x3fff, 0x9000, 4097));
    assert(latx_hot_code_overlap(0x9ffe, 0x3000, 4, 0x4fff, 0x3000, 2));
    assert(!latx_hot_code_overlap(0x9ffe, 0x3000, 4, 0xa000, none, 2));
    assert(!latx_hot_code_overlap(0x9ffe, 0x3000, 4, 0x3002, none, 2));
    assert(!latx_hot_code_overlap(0x9ffe, 0x3000, 4, 0x9ffd, none, 1));
    assert(!latx_hot_code_overlap(0x9ffe, 0x3000, 4, none, none, 2));
    puts("hot code: PASS");
    return 0;
}
