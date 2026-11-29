#!/usr/bin/env python3

# SPDX-FileCopyrightText: 2024-2026 LATS Project Authors
#
# SPDX-License-Identifier: GPL-2.0-only

"""Exercise AOT TU return pairing and its closed cross-page gate."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[4]
base = root / 'target/i386/latx'
ras = (base / 'optimization/sys-ras.c').read_text()
load = (base / 'sbt/sys-aot-load.c').read_text()


def function(source, signature):
    start = source.index(signature)
    return source[start:source.index('\n}', start) + 2] + '\n'


program = r'''
#include <assert.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#define TARGET_PAGE_MASK (~UINT64_C(4095))
#define IS_HRAS_CALL 0x80
#define CF_INVALID 0x40000
#define MF_RAS_CLEAR_B0 0x400
#define MF_MTCC_ID_MASK 0x0f000000
#define MF_MTCC_ID_SHIFT 24
#define TB_JMP_OFFSET_INVALID 0xffff
#define LATX_RAS_TP_CALL_COLD_INSNS 5
#define QEMU_BUILD_BUG_ON(expr) _Static_assert(!(expr), #expr)
#define LATXS_RAS_TP_COLD_OFFSET(tb) ((tb)->s_data->cold)
#define TB_TU_PAGES(tb) ((tb)->s_data->pages)
#define tb_cflags(tb) ((tb)->cflags)
#define get_mask_from_miscflags(tb, mask, shift) (((tb)->misc_flags & mask) >> shift)
typedef uint64_t vaddr, target_ulong;
enum { IR1_TYPE_CALL, IR1_TYPE_CALLIN };
typedef struct TranslationBlock TranslationBlock;
struct side {
    TranslationBlock *next_tb[2];
    void *pages;
    unsigned cold, last_ir1_type;
};
struct TranslationBlock {
    vaddr pc, cs_base;
    unsigned size, icount, ir2_num, flags, cflags, bool_flags, misc_flags;
    uint16_t jmp_reset_offset[2];
    struct { void *ptr; size_t offset_in_tu; } tc;
    struct side *s_data;
};
typedef struct { struct { unsigned top, reset_pending; } ras_tp; } CPUX86State;
typedef struct { TranslationBlock *linked; } CPUState;
static unsigned option_tu_hras = 2;
static uintptr_t tb_tu_identity(const TranslationBlock *tb)
{
    return (uintptr_t)tb->tc.ptr - tb->tc.offset_in_tu;
}
static void flush_idcache_range(uintptr_t rx, uintptr_t rw, size_t size)
{
    assert(rx == rw && size == 16);
}
static bool latxs_ras_tp_link_initial(CPUState *cpu, TranslationBlock *from,
                                     TranslationBlock *to)
{
    if (from->misc_flags & MF_RAS_CLEAR_B0) {
        return false;
    }
    cpu->linked = to;
    return true;
}
'''
for src, signature in (
    (ras, 'static inline bool hras_local_member('),
    (ras, 'bool latxs_hras_paired_return('),
    (load, 'static void aot_clear_cross_page_ras_call('),
    (load, 'static void aot_link_tu_ras_tp('),
):
    program += function(src, signature)

program += r'''
int main(void)
{
    uint32_t code[64] = {0};
    unsigned pages, other_pages;
    struct side a = { .pages = &pages, .cold = 160 }, b = { .pages = &pages };
    TranslationBlock call = { .pc = 0x41fffe, .size = 5, .ir2_num = 16,
        .bool_flags = IS_HRAS_CALL, .jmp_reset_offset = {64},
        .tc.ptr = code, .s_data = &a };
    TranslationBlock ret = { .pc = 0x420003, .size = 4, .icount = 1, .ir2_num = 1,
        .tc = { code + 16, 64 }, .s_data = &b };
    TranslationBlock *members[] = { &call, &ret };
    a.next_tb[1] = &ret;

    /* Mode 1 changes the CALL hint, not ownership of the local return. */
    for (unsigned mode = 1; mode <= 2; mode++) {
        CPUState cpu = {0};
        option_tu_hras = mode;
        code[44] = 0x53fffff0;
        aot_link_tu_ras_tp(&cpu, &call, members, 2, code, true);
        assert(cpu.linked == &ret);
        assert(code[40] == 0x02c00002 && code[43] == 0x03400000);
        assert(code[44] == 0x53fffff0); /* Original cold branch survives. */
    }

    /* Reject a PC match that lacks lifetime, context, or a proven entry. */
    for (unsigned test = 0; test < 8; test++) {
        CPUState cpu = {0};
        TranslationBlock old = ret;
        switch (test) {
        case 0: a.pages = b.pages = NULL; break;
        case 1: b.pages = &other_pages; break;
        case 2: ret.tc.offset_in_tu += 4; break;
        case 3: ret.cflags = CF_INVALID; break;
        case 4: ret.ir2_num = 0; break;
        case 5: a.next_tb[1] = NULL; break;
        case 6: call.jmp_reset_offset[0] = 68; break;
        case 7: option_tu_hras = 0; break;
        }
        code[40] = 0;
        aot_link_tu_ras_tp(&cpu, &call, members, 2, code, true);
        assert(!cpu.linked && code[40] == 0x02c00002);
        a.pages = b.pages = &pages;
        a.next_tb[1] = &ret;
        call.jmp_reset_offset[0] = 64;
        option_tu_hras = 2;
        ret = old;
    }
    CPUState cpu = {0};
    aot_link_tu_ras_tp(&cpu, &call, members, 2, code, false);
    assert(!cpu.linked);
    call.misc_flags = MF_RAS_CLEAR_B0;
    code[40] = 0;
    aot_link_tu_ras_tp(&cpu, &call, members, 2, code, true);
    assert(!cpu.linked && !code[40]);

    /* The indirect form must end in JIRL at the real local return. */
    call.misc_flags = call.bool_flags = 0;
    a.last_ir1_type = IR1_TYPE_CALLIN;
    code[15] = 0x4c0000a1;
    aot_link_tu_ras_tp(&cpu, &call, members, 2, code, true);
    assert(cpu.linked == &ret);
    cpu.linked = NULL;
    code[15] = 0x03400000;
    aot_link_tu_ras_tp(&cpu, &call, members, 2, code, true);
    assert(!cpu.linked);

    /* Legacy same-page lookup is unchanged when the pair is absent. */
    call.pc = 0x41f00;
    ret.pc = call.pc + call.size;
    a.next_tb[1] = NULL;
    code[40] = 0;
    aot_link_tu_ras_tp(&cpu, &call, members, 2, code, false);
    assert(cpu.linked == &ret && !code[40]);
}
'''

with tempfile.TemporaryDirectory(prefix='aot-tu-ras-return-') as directory:
    binary = Path(directory) / 'check'
    subprocess.run(['cc', '-std=gnu11', '-Wall', '-Wextra', '-Werror',
                    '-x', 'c', '-o', str(binary), '-'],
                   input=program, text=True, check=True)
    subprocess.run([str(binary)], check=True)
print('PASS: AOT TU cross-page return pairing, guards, and cold fallback')
