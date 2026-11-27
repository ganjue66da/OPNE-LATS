/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef LATX_HOT_CODE_H
#define LATX_HOT_CODE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "latx-hotness.h"

#define LATX_HOT_PAGE_SIZE (UINT64_C(1) << LATX_HOT_PAGE_BITS)

static inline size_t latx_hot_code_first(uint64_t pc, size_t size)
{
    size_t remaining = LATX_HOT_PAGE_SIZE - (pc & (LATX_HOT_PAGE_SIZE - 1));
    return size < remaining ? size : remaining;
}

/* Page 0 includes the instruction offset; page 1 is a page base or -1. */
static inline bool latx_hot_code_mapping(uint64_t pc, size_t size,
        uint64_t phys_pc, uint64_t phys_page1,
        uint64_t live_pc, uint64_t live_page1)
{
    size_t first = latx_hot_code_first(pc, size);
    bool crosses = size > first;
    return size && size - first <= LATX_HOT_PAGE_SIZE &&
        phys_pc != UINT64_MAX && phys_pc == live_pc &&
        phys_page1 == live_page1 &&
        ((phys_pc ^ pc) & (LATX_HOT_PAGE_SIZE - 1)) == 0 &&
        (crosses ? phys_page1 != UINT64_MAX &&
                   !(phys_page1 & (LATX_HOT_PAGE_SIZE - 1)) :
                   phys_page1 == UINT64_MAX);
}

/* Virtual neighbours need not have contiguous physical or host addresses. */
static inline uint64_t latx_hot_code_hash(const void *code0, const void *code1,
                                          uint64_t pc, size_t size)
{
    const uint8_t *parts[] = { code0, code1 };
    size_t first = latx_hot_code_first(pc, size);
    size_t lengths[] = { first, size - first };
    uint64_t hash = UINT64_C(14695981039346656037);
    for (unsigned part = 0; part < 2; part++) {
        for (size_t i = 0; i < lengths[part]; i++) {
            hash = (hash ^ parts[part][i]) * UINT64_C(1099511628211);
        }
    }
    return hash;
}

static inline bool latx_hot_code_overlap(uint64_t a0, uint64_t a1, size_t asize,
                                          uint64_t b0, uint64_t b1, size_t bsize)
{
    uint64_t a[] = { a0, a1 }, b[] = { b0, b1 };
    size_t afirst = latx_hot_code_first(a0, asize);
    size_t bfirst = latx_hot_code_first(b0, bsize);
    size_t alen[] = { afirst, asize - afirst };
    size_t blen[] = { bfirst, bsize - bfirst };
    for (unsigned i = 0; i < 2; i++) {
        for (unsigned j = 0; j < 2; j++) {
            if (a[i] != UINT64_MAX && b[j] != UINT64_MAX &&
                alen[i] && blen[j] &&
                (a[i] <= b[j] ? b[j] - a[i] < alen[i] :
                                a[i] - b[j] < blen[j])) {
                return true;
            }
        }
    }
    return false;
}
#endif
