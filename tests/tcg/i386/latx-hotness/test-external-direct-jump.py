#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Execute the production external-TU tail encoder and decode its destinations."""
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[4]
source = (root / 'target/i386/latx/translator/sys-eob.c').read_text()
start = source.index('static bool external_tu_direct_jump(')
brace = source.index('{', start)
depth = 1
end = brace + 1
while depth:
    depth += (source[end] == '{') - (source[end] == '}')
    end += 1
function = source[start:end]
program = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
static int64_t sextract64(uint64_t value, unsigned start, unsigned length)
{
    return (int64_t)(value << (64 - start - length)) >> (64 - length);
}
""" + function + r"""
static int64_t signed_bits(uint64_t value, unsigned width)
{
    uint64_t mask = UINT64_C(1) << (width - 1);
    return (value & mask) ? (int64_t)(value - (mask << 1)) : (int64_t)value;
}
static void check(int64_t words, bool aligned)
{
    uint32_t code[2] = { 0xdeadbeef, 0x12345678 };
    uintptr_t origin = (uintptr_t)code;
    uintptr_t target = origin + (uint64_t)(words * 4) + !aligned;
    int64_t upper = (words + (1 << 15)) >> 16;
    bool expected = aligned && words >= -(INT64_C(1) << 35) &&
                    words < (INT64_C(1) << 35) &&
                    upper >= -(INT64_C(1) << 19) &&
                    upper < (INT64_C(1) << 19);
    bool ok = external_tu_direct_jump(code, target);
    assert(ok == expected);
    if (!ok) {
        assert(code[0] == 0xdeadbeef && code[1] == 0x12345678);
        return;
    }
    uintptr_t decoded, alias_decoded;
    uintptr_t alias_origin = origin | UINT64_C(0x9000000000000000);
    if ((code[0] & 0xfc000000) == 0x50000000) {
        uint32_t imm = ((code[0] & 0x3ff) << 16) |
                       ((code[0] >> 10) & 0xffff);
        assert(code[1] == 0x03400000);
        decoded = origin + signed_bits(imm, 26) * 4;
        alias_decoded = alias_origin + signed_bits(imm, 26) * 4;
        assert(words >= -(INT64_C(1) << 25) && words < (INT64_C(1) << 25));
    } else {
        assert((code[0] & 0xfe00001f) == 0x1e000004);
        assert((code[1] & 0xfc0003ff) == 0x4c000080);
        decoded = origin + signed_bits((code[0] >> 5) & 0xfffff, 20) *
                           (INT64_C(1) << 18);
        decoded += signed_bits((code[1] >> 10) & 0xffff, 16) * 4;
        alias_decoded = alias_origin +
            signed_bits((code[0] >> 5) & 0xfffff, 20) * (INT64_C(1) << 18) +
            signed_bits((code[1] >> 10) & 0xffff, 16) * 4;
    }
    assert(decoded == target);
    /* DMW aliases preserve the displacement as well as the target identity. */
    assert(alias_decoded == (target | UINT64_C(0x9000000000000000)));
}
int main(void)
{
    const int64_t points[] = {0, 1, -1, 32767, 32768, -32768, -32769,
        (INT64_C(1) << 25)-1, INT64_C(1) << 25,
        -(INT64_C(1) << 25), -(INT64_C(1) << 25)-1,
        (INT64_C(1) << 35)-32769, (INT64_C(1) << 35)-32768,
        (INT64_C(1) << 35)-1, INT64_C(1) << 35,
        -(INT64_C(1) << 35), -(INT64_C(1) << 35)-1};
    for (unsigned i = 0; i < sizeof(points)/sizeof(points[0]); i++) {
        check(points[i], true);
        check(points[i], false);
    }
    uint64_t state = 0x31415927;
    for (unsigned i = 0; i < 10000; i++) {
        state = state * UINT64_C(6364136223846793005) + 1;
        check((int64_t)(state >> 27) - (INT64_C(1) << 36), true);
    }
    puts("external TU: short/long destinations, carry, DMW and rejection OK");
    return 0;
}
"""
with tempfile.TemporaryDirectory(prefix='external-tu-jump-') as directory:
    path = Path(directory)
    (path / 'test.c').write_text(program)
    subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall', '-Wextra',
                    '-Werror', '-O2', str(path / 'test.c'),
                    '-o', str(path / 'test')], check=True)
    subprocess.run([str(path / 'test')], check=True)
