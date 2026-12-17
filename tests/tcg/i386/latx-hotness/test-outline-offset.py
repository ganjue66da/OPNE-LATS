#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check real TU fixups for tail labels and the 16-bit patch boundary."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
root = Path(__file__).resolve().parents[4]
source = (root / 'target/i386/latx/optimization/sys-tu.c').read_text()
start = source.index('static void fix_jmp_insn_offset(')
function = source[start:source.index('\n}', start) + 2]
header = (root / 'include/exec/translation-block.h').read_text()
start = header.index('static inline bool latxs_tu_full_tier(')
full_tier = header[start:header.index('\n}', start) + 2]
harness = r'''
#include <assert.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#define CONFIG_SOFTMMU 1
#define qatomic_read(p) (*(p))
#define g_assert assert
#define TB_JMP_OFFSET_INVALID 0xffff
#define TB_JMP_CP_DATA_OFF 0xff
#define TB_JMP_CP_DATA_VALID 0x100
#define IS_HRAS_CALL 0x80
#define IRQ_CHECK_BLOCK_START 1
static int option_tu_hras, option_int_opt;
typedef struct { unsigned val; } IR2_OPND;
typedef struct { uint16_t tu_generation_offset_patch[2]; } Side;
typedef struct {
    uint16_t jmp_reset_offset[2], jmp_insn_offset[2], jmp_cp_data[2];
    unsigned bool_flags, link_opt[2], label_pos_nocheck;
    bool tier_hot, tier_aot_cold;
    Side *s_data;
} TranslationBlock;
typedef struct {
    TranslationBlock *curr_tb;
    IR2_OPND int_nocheck_label;
} TRANSLATION_DATA;
static TRANSLATION_DATA td;
static struct { TRANSLATION_DATA *tr_data; } local_env = {&td};
#define lsenv (&local_env)
static int latxs_ir2_opnd_label_id(IR2_OPND *label) { return label->val; }
'''
harness += full_tier + "\n"
harness += function
harness += r'''
int main(void)
{
    int positions[8] = {0};
    Side side;
    static TranslationBlock tb;
    td.curr_tb = &tb;
    for (unsigned which = 0; which < 2; which++) {
        for (unsigned bytes = 65520; bytes < 65540; bytes += 4) {
            memset(&tb, 0, sizeof(tb));
            tb.s_data = &side;
            tb.tier_hot = which == 0;
            tb.tier_aot_cold = which == 1;
            for (int i = 0; i < 2; i++) {
                tb.jmp_reset_offset[i] = TB_JMP_OFFSET_INVALID;
                tb.jmp_insn_offset[i] = TB_JMP_OFFSET_INVALID;
                side.tu_generation_offset_patch[i] = TB_JMP_OFFSET_INVALID;
            }
            unsigned base = 123;
            positions[1] = base + bytes / 4;
            positions[2] = positions[1] - 6;
            tb.jmp_reset_offset[which] = 1;
            tb.jmp_cp_data[which] = 2;
            tb.link_opt[which] = 1;
            side.tu_generation_offset_patch[which] = 2;
            fix_jmp_insn_offset(positions, base);
            if (bytes <= 65524) {
                assert(tb.jmp_insn_offset[which] == bytes);
                assert(tb.jmp_reset_offset[which] == bytes + 8);
                assert(tb.jmp_cp_data[which] == (TB_JMP_CP_DATA_VALID | 6));
                assert(side.tu_generation_offset_patch[which] == bytes - 24);
            } else {
                assert(tb.jmp_insn_offset[which] == TB_JMP_OFFSET_INVALID);
                assert(tb.jmp_reset_offset[which] == TB_JMP_OFFSET_INVALID);
                assert(tb.jmp_cp_data[which] == 0 && tb.link_opt[which] == 0);
                assert(side.tu_generation_offset_patch[which] == TB_JMP_OFFSET_INVALID);
            }
        }
    }
    /* A label at the end of the TU is still resolved relative to its own
     * member, after every label position is available. */
    for (int member = 0; member < 3; member++) {
        memset(&tb, 0, sizeof(tb));
        tb.tier_hot = true;
        tb.s_data = &side;
        tb.jmp_reset_offset[0] = 1;
        tb.jmp_reset_offset[1] = TB_JMP_OFFSET_INVALID;
        side.tu_generation_offset_patch[0] = 2;
        side.tu_generation_offset_patch[1] = TB_JMP_OFFSET_INVALID;
        positions[1] = 1000;
        positions[2] = 990;
        fix_jmp_insn_offset(positions, member * 100);
        assert(tb.jmp_insn_offset[0] == (1000 - member * 100) * 4);
        assert(side.tu_generation_offset_patch[0] == (990 - member * 100) * 4);
    }
}
'''
with tempfile.TemporaryDirectory(prefix='outline-offset-') as tmp:
    c, exe = Path(tmp) / 'test.c', Path(tmp) / 'test'
    c.write_text(harness)
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) +
                   ['-std=gnu11', '-O2', '-Wall', '-Werror', str(c), '-o', str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
print('PASS: tail fixups, both successor slots, 16-bit boundaries and disabled bypass')
