#!/usr/bin/env python3

# SPDX-FileCopyrightText: 2024-2026 LATS Project Authors
#
# SPDX-License-Identifier: GPL-2.0-only

"""Check that proof-only CALL dependencies trigger owner-page invalidation."""

from pathlib import Path
import subprocess
import tempfile


root = Path(__file__).resolve().parents[4]
source = (root / "target/i386/latx/sbt/sys-aot-load.c").read_text()
start = source.index("static bool aot_tu_has_nonmember_page(")
end = source.index("\ntypedef struct AOTTUStaticSummary", start)

program = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>

#define TARGET_PAGE_MASK (~(uint64_t)4095)
#define TARGET_PAGE_SIZE 4096U
#define AOT_TU_MAX_PAGES 16

typedef struct aot_tu_head {
    uint64_t first_pc;
    uint32_t page_count;
    uint32_t tb_count;
} aot_tu_head;

typedef struct aot_tu_page {
    int64_t pc_delta;
} aot_tu_page;

typedef struct aot_block {
    uint64_t pc;
    uint64_t page_addr[2];
} aot_block;
""" + source[start:end] + r"""

int main(void)
{
    aot_tu_head tu = { .first_pc = 0x401234, .page_count = 2, .tb_count = 2 };
    aot_tu_page pages[2] = {
        { .pc_delta = 0 },
        { .pc_delta = 8192 },
    };
    aot_block blocks[2] = {
        { .pc = 0x401234, .page_addr = { 0x8000, (uint64_t)-1 } },
        { .pc = 0x402010, .page_addr = { 0x9000, (uint64_t)-1 } },
    };

    assert(aot_tu_has_nonmember_page(&tu, pages, blocks));

    /* A dependency page is not proof-only when any member consumes it. */
    pages[1].pc_delta = 4096;
    blocks[1].pc = 0x402010;
    blocks[1].page_addr[0] = 0x9020;
    assert(!aot_tu_has_nonmember_page(&tu, pages, blocks));

    /* A spanning member also owns the next guest page. */
    blocks[1].pc = 0x401f00;
    blocks[1].page_addr[0] = 0x8000;
    blocks[1].page_addr[1] = 0x9000;
    assert(!aot_tu_has_nonmember_page(&tu, pages, blocks));

    /* Dropping the extra dependency leaves an ordinary member-only TU. */
    tu.page_count = 1;
    assert(!aot_tu_has_nonmember_page(&tu, pages, blocks));
    return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="lats-callee-flag-dependency-") as temp:
    path = Path(temp)
    src = path / "check.c"
    src.write_text(program)
    subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                    "-Wno-sign-compare",
                    str(src), "-o", str(path / "check")], check=True)
    subprocess.run([str(path / "check")], check=True)

print("PASS: proof-only CALL dependencies are distinguished from members")
