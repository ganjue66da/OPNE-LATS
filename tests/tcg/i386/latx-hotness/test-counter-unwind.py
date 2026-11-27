#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise production recovery for a counter stored after the guest body."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[4]
source = (root / 'accel/tcg/translate-all.c').read_text()
production = ''
for name in ('static uint8_t *encode_sleb128(', 'static int64_t decode_sleb128(',
             'static int cpu_unwind_data_from_tb('):
    start = source.index(name)
    production += source[start:source.index('\n}', start) + 2] + '\n'
harness = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#define CONFIG_SOFTMMU 1
#define TARGET_LONG_BITS 64
#define TARGET_INSN_START_WORDS 2
#define CF_PCREL 1
#define GETPC_ADJ 2
#define TB_JMP_OFFSET_INVALID UINT16_MAX
typedef struct {
    struct { uint8_t *ptr; } tc;
    uint8_t *search_ptr;
    uint64_t pc;
    unsigned icount, ir2_num, cflags;
    uint16_t tier_counter_offset, tier_counter_end;
    bool quicktrans, tu;
} TranslationBlock;
static bool option_split_search;
static bool tb_is_tu(TranslationBlock *tb) { return tb->tu; }
static unsigned tb_cflags(TranslationBlock *tb) { return tb->cflags; }
""" + production + r"""
int main(void)
{
    uint8_t code[128]={0}, search[32];
    TranslationBlock tb={ .tc={code}, .search_ptr=search, .pc=0x123450,
        .icount=2, .ir2_num=20, .quicktrans=true,
        .tier_counter_end=40, .tier_counter_offset=52 };
    for (unsigned prefix=0; prefix<2; prefix++) {
      unsigned first_end=prefix ? 32 : 12;
      tb.tier_counter_end=prefix ? 60 : 40;
      for (unsigned relative=0; relative<2; relative++) {
        tb.cflags=relative ? CF_PCREL : 0;
        uint8_t *p=search;
        p=encode_sleb128(p,relative ? tb.pc : 0);
        p=encode_sleb128(p,8); p=encode_sleb128(p,first_end);
        p=encode_sleb128(p,4); p=encode_sleb128(p,16);
        p=encode_sleb128(p,tb.tier_counter_end-first_end);
        memcpy(code+80,search,p-search);
        for (unsigned split=0; split<2; split++) {
            option_split_search=split;
            for (unsigned offset=0; offset<80; offset++) {
                uint64_t state[2];
                bool first=offset<first_end || offset>=tb.tier_counter_end;
                int left=cpu_unwind_data_from_tb(&tb,
                    (uintptr_t)code+offset-GETPC_ADJ,state);
                assert(left==(first ? 2 : 1));
                assert(state[0]==tb.pc+(first ? 0 : 4));
                assert(state[1]==(first ? 8 : 24));
            }
            uint64_t state[2];
            assert(cpu_unwind_data_from_tb(&tb,(uintptr_t)code+80-GETPC_ADJ,state)<0);
            assert(cpu_unwind_data_from_tb(&tb,(uintptr_t)code-3,state)<0);
            tb.quicktrans=false;
            assert(cpu_unwind_data_from_tb(&tb,(uintptr_t)code+tb.tier_counter_end+4-GETPC_ADJ,state)<0);
            tb.quicktrans=true;
            tb.tier_counter_offset=TB_JMP_OFFSET_INVALID;
            assert(cpu_unwind_data_from_tb(&tb,(uintptr_t)code+tb.tier_counter_end+4-GETPC_ADJ,state)<0);
            tb.tier_counter_offset=52;
        }
    }
    }
    puts("PASS inline/trailing counter recovery: first guest state, body boundaries, split search, PC-relative TB and rejected ranges");
}
"""
with tempfile.TemporaryDirectory(prefix='counter-unwind-') as tmp:
    c, exe = Path(tmp) / 'test.c', Path(tmp) / 'test'
    c.write_text(harness)
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) +
                   ['-std=gnu11', '-O2', '-Wall', '-Werror', str(c), '-o', str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
