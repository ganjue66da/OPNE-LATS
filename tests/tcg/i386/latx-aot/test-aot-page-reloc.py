#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise compact RIP page relocation boundaries and saved opcode checks."""
from pathlib import Path
import os
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[4]
latx = root / 'target/i386/latx'


def function(path, signature):
    source = (latx / path).read_text()
    start = source.index(signature)
    end = source.index('{', start) + 1
    depth = 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end] + '\n'


source = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#define HF_CPL_MASK 3
#define LATS_AOT_DISK_TU 1
#include "lats/aot-format.h"
#define IR1_TYPE_CALLIN 1
static bool aot_reloc_slots_valid(const aot_rel *rel)
{ return rel->kind == LOAD_GUEST_PAGE_ADDR &&
         (rel->rel_slots_num == 1 || rel->rel_slots_num == 2); }
'''
source += function('include/sys-aot.h', 'static inline bool aot_guest_addr_fits_s32(')
source += function('include/sys-aot.h', 'static inline unsigned aot_guest_page_reloc_slots(')
source += function('sbt/sys-aot-reloc.c', 'bool test_tb_reloc(')
source += function('sbt/sys-aot-format.c', 'static bool aot_hras_call_loads_valid(')
source += r'''
int main(void)
{
    aot_rel rel = { .kind = LOAD_GUEST_PAGE_ADDR, .rel_slots_num = 1 };
    assert(test_tb_reloc(&rel, 1, 0x7ffff000));
    assert(test_tb_reloc(&rel, 1, 0xffffffff80000000ULL));
    assert(!test_tb_reloc(&rel, 1, 0x80000000));
    assert(!test_tb_reloc(&rel, 1, 0x1001));
    rel.rel_slots_num = 2;
    assert(test_tb_reloc(&rel, 1, 0x80000000));
    assert(test_tb_reloc(&rel, 1, 0xfff8000000000000ULL));
    assert(!test_tb_reloc(&rel, 1, 0x0008000000000000ULL));
    assert(!test_tb_reloc(&rel, 1, 0xfff7fffffffff000ULL));
    aot_block tb = { .ir2_num = 2 };
    uint32_t code[2] = { 0x14000004, 0x16000004 };
    assert(aot_hras_call_loads_valid(&tb, &rel, 1, (void *)code, 8, 0));
    assert(!aot_hras_call_loads_valid(&tb, &rel, 1, (void *)code, 4, 0));
    tb.ir2_num = 1;
    assert(!aot_hras_call_loads_valid(&tb, &rel, 1, (void *)code, 8, 0));
    tb.ir2_num = 2;
    code[1] = 0x16000005;  /* different destination register */
    assert(!aot_hras_call_loads_valid(&tb, &rel, 1, (void *)code, 8, 0));
    rel.rel_slots_num = 1;
    assert(aot_hras_call_loads_valid(&tb, &rel, 1, (void *)code, 8, 0));
    rel.kind = LOAD_GUEST_ADDR;
    assert(!test_tb_reloc(&rel, 1, 0x1000));
    rel.rel_slots_num = 2;
    assert(!test_tb_reloc(&rel, 1, 0x80000000));
    rel.rel_slots_num = 3;
    assert(test_tb_reloc(&rel, 1, 0x80000000));
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix='aot-page-reloc-') as tmp:
    c, exe = Path(tmp) / 'check.c', Path(tmp) / 'check'
    c.write_text(source)
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) +
                   ['-std=gnu11', '-Wall', '-Wextra', '-Werror',
                    '-I', str(root / 'include'), str(c), '-o', str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
print('PASS: RIP page slots, rebase fallback and saved opcode validation')
