#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Execute the production cold-edge predicate and add_tu branch emission."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[4]
patterns = (root / 'target/i386/latx/translator/sys-tr-instptn.c').read_text()
start = patterns.index('static bool tu_defer_next_flags(')
predicate = patterns[start:patterns.index('\n}', start) + 2]
start = patterns.index('static bool tu_next_overwrites_flags_safely(')
predicate += patterns[start:patterns.index('\n}', start) + 2]
start = patterns.index('static int tu_defer_flag_edge(')
predicate += patterns[start:patterns.index('\n}', start) + 2]
source = (root / 'target/i386/latx/optimization/sys-tu.c').read_text()
start = source.index('void add_tu(IR2_OPCODE ')
emitter = source[start:source.index('\nstatic bool latxs_tr_ir2_generate_in_tu', start)]
harness = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#define CONFIG_SOFTMMU 1
#define CONFIG_LATX_TU 1
#define TU_TB_INDEX_NEXT 0
#define TU_TB_INDEX_TARGET 1
#define TB_JMP_RESET_OFFSET_INVALID -1
#define IRQ_CHECK_ASYNC_NOTIFY 3
#define IR2_OPND_INV -1
#define LISA_INVALID -2
#define LISA_LABEL 0
#define LISA_B 1
#define LISA_BEQZ 2
#define LISA_BNEZ 3
#define __ALL_EFLAGS 63
enum { X86_INS_NOP, X86_INS_MOV, X86_INS_ADD, X86_INS_SUB, X86_INS_CMP,
       X86_INS_TEST, X86_INS_AND, X86_INS_OR, X86_INS_XOR, X86_INS_ADC };
enum { GPR = 1, IMM, MEM };
typedef int IR2_OPCODE;
typedef struct { int _type, val; } IR2_OPND;
typedef int IR1_OPND;
typedef struct { unsigned use, def; } IR1_EFLAG_USEDEF;
typedef struct { unsigned pc, next, opcode, prefix, nr;
    IR1_OPND operands[2]; IR1_EFLAG_USEDEF flags; } IR1_INST;
typedef struct TranslationBlock TranslationBlock;
typedef struct {
    int eflag_use, tu_jmp[2];
    TranslationBlock *next_tb[2];
    IR1_INST *ir1;
} TBData;
struct TranslationBlock {
    unsigned pc;
    TBData *s_data;
    struct { void *ptr; } tc;
    bool member, tier_hot;
    unsigned icount;
};
static struct { TranslationBlock *curr_tb; int ir2_asm_nr; } td;
static struct { __typeof__(td) *tr_data; } local_env = { &td };
#define lsenv (&local_env)
static struct { int flags; } tu;
#define tu_data (&tu)
static int option_int_opt;
static bool adjacent, interrupt_check, cross_page_direct, profiled_cold;
static bool aot_branch_recording;
static struct { TranslationBlock *branch; IR2_OPND cold_label;
    int branch_end; bool emitted; } *aot_branch_layout;
static bool latxs_tu_aot_cold_backedge(TranslationBlock *tb)
{ return tb == td.curr_tb && profiled_cold; }
static bool tb_is_in_tb_list(TranslationBlock *tb) { return tb->member; }
static bool tb_is_adjacent(TranslationBlock *a, TranslationBlock *b)
{ (void)a; (void)b; return adjacent; }
static unsigned get_page(unsigned pc) { return pc >> 12; }
static unsigned ir1_addr(IR1_INST *i) { return i->pc; }
static unsigned ir1_addr_next(IR1_INST *i) { return i->next; }
static unsigned ir1_target_addr(IR1_INST *i) { return i->pc - 1; }
static bool ir1_is_branch(IR1_INST *i) { return true; }
static unsigned ir1_opcode(IR1_INST *i) { return i->opcode; }
static unsigned ir1_prefix(IR1_INST *i) { return i->prefix; }
static unsigned ir1_opnd_num(IR1_INST *i) { return i->nr; }
static IR1_OPND *ir1_get_opnd(IR1_INST *i, unsigned n) { return &i->operands[n]; }
static bool ir1_opnd_is_gpr(IR1_OPND *o) { return *o == GPR; }
static bool ir1_opnd_is_imm(IR1_OPND *o) { return *o == IMM; }
static IR1_EFLAG_USEDEF latxs_ir1_get_tu_eflag_usedef(IR1_INST *i) { return i->flags; }
static bool latxs_check_interrupt_at_block_end(void) { return interrupt_check; }
static bool tucp_fast_tu_direct(void) { return cross_page_direct; }
static bool latxs_ir2_opnd_is_inv(IR2_OPND *o) { return o->_type == IR2_OPND_INV; }
static unsigned label_id;
static IR2_OPND latxs_ir2_opnd_new_label(void) { return (IR2_OPND){0, ++label_id}; }
typedef struct { int op, dest; } Event;
static Event events[32];
static unsigned count;
static void emit(int op, int dest) { assert(count < 32); events[count++] = (Event){op,dest}; }
static void latxs_append_ir2_opnd1(int op, IR2_OPND *label) { emit(op, label->val); }
static void latxs_append_ir2_opnd2(int op, IR2_OPND *a, IR2_OPND *label)
{ (void)a; emit(op, label->val); }
static void latxs_append_ir2_opnd3(int op, IR2_OPND *a, IR2_OPND *b, IR2_OPND *label)
{ (void)a; (void)b; emit(op, label->val); }
static void latxs_append_ir2_opnda(int op, int ignored) { (void)ignored; emit(op,100); }
static int get_current_inst_addr(TranslationBlock *tb) { (void)tb; return count * 4; }
static int bcc_opcode_convert(int op) { return op == LISA_BEQZ ? LISA_BNEZ : LISA_BEQZ; }
static void tu_emit_condition(int op, IR2_OPND *a, IR2_OPND *b, IR2_OPND *label)
{ emit(op, label->val); }
static bool aot_branch_backward_next(TranslationBlock *t, TranslationBlock *n, unsigned pc)
{ return false; }
static bool aot_branch_local_edges(TranslationBlock *t, TranslationBlock *n, TranslationBlock *b)
{ return false; }
static void aot_profile_tu_branch(TranslationBlock *t, int op, IR2_OPND *a, IR2_OPND *b)
{ assert(false); }
static void tu_jcc_nop_gen(TranslationBlock *tb, int n, bool target)
{ (void)tb; (void)n; emit(LISA_B, target ? 100 : 101); }
static bool latxs_tr_generate_hot_conditional_exit(IR1_INST *branch, int succ,
        IR2_OPCODE op, IR2_OPND a, IR2_OPND b)
{ return false; }
static void latxs_tr_generate_exit_tb(IR1_INST *i, int succ)
{ (void)i; emit(10, succ); }
#define TU_EFLAG_OPT_VALID(t) ((t)->flags)
#define TU_EFLAG_OPT_RESET(t) ((t)->flags = false)
#define TU_EFLAG_OPT_GEN(t) do { if ((t)->flags) { emit(11, 0); (t)->flags = false; } } while (0)
""" + predicate + emitter + r"""
static void execute(bool taken, int wanted_flags, int wanted_edge)
{
    int flags = 0;
    for (unsigned pc = 0, steps = 0; pc < count && steps++ < 64; pc++) {
        Event e = events[pc];
        if (e.op == 11) flags++;
        if (e.op == 10) { assert(flags == wanted_flags && e.dest == wanted_edge); return; }
        if (e.op != LISA_B && !((e.op == LISA_BEQZ && taken) ||
                                  (e.op == LISA_BNEZ && !taken))) continue;
        if (e.dest >= 100) {
            assert(flags == wanted_flags && 101 - e.dest == wanted_edge);
            return;
        }
        unsigned dest;
        for (dest = 0; dest < count; dest++) {
            if (events[dest].op == LISA_LABEL && events[dest].dest == e.dest) break;
        }
        assert(dest < count);
        pc = dest;
    }
    /* Adjacent NEXT falls through the end of this member. */
    assert(flags == wanted_flags && wanted_edge == 0);
}
int main(void)
{
    TBData a = {0}, b = {.eflag_use=1}, c = {0};
    TranslationBlock source = {.pc=0x1000, .s_data=&a, .member=true};
    TranslationBlock next = {.pc=0x1010, .s_data=&b};
    TranslationBlock target = {.pc=0x1020, .s_data=&c, .member=true};
    td.curr_tb = &source;
    assert(!tu_defer_next_flags(&source, &next, NULL));
    c.eflag_use = 1;
    assert(!tu_defer_next_flags(&source, &next, &target));
    c.eflag_use = 0;
    b.eflag_use = 0;
    assert(!tu_defer_next_flags(&source, &next, &target));
    b.eflag_use = 1;
    target.member = false;
    assert(!tu_defer_next_flags(&source, &next, &target));
    adjacent = true;
    assert(tu_defer_next_flags(&source, &next, &target));
    adjacent = false;
    target.member = true;
    for (unsigned missing = 0; missing < 2; missing++) {
      for (unsigned backward = 0; backward < 2; backward++) {
       for (unsigned cross = 0; cross < 2; cross++) {
         target.pc = backward ? 0xff0 : cross ? 0x2020 : 0x1020;
         interrupt_check = backward;
         cross_page_direct = !cross;
         a.next_tb[0] = missing ? NULL : &next;
         a.next_tb[1] = &target;
         assert(tu_defer_next_flags(&source, a.next_tb[0], &target));
         tu.flags = true;
         count = label_id = 0;
         IR2_OPND cond = {0,0}, inv = {IR2_OPND_INV,0}, label = {0,100};
         IR1_INST branch = {source.pc, source.pc+2};
         add_tu(LISA_BEQZ, cond, inv, label, &branch);
         /* Both real branch directions retain the architectural flags. */
         execute(false, 1, 0);
         execute(true, 0, 1);
         assert(!tu.flags);
       }
      }
    }
    next.member=true; b.eflag_use=0; target.member=false; c.eflag_use=1;
    assert(tu_defer_flag_edge(&source,&next,&target)==2);
    b.eflag_use=1;
    assert(!tu_defer_flag_edge(&source,&next,&target));
    b.eflag_use=0; next.member=false;
    assert(!tu_defer_flag_edge(&source,&next,&target));
    next.member=true; c.eflag_use=0;
    assert(!tu_defer_flag_edge(&source,&next,&target));
    c.eflag_use=1;
    for (unsigned missing=0; missing<2; missing++) {
      for (unsigned adj=0; adj<2; adj++) {
       for (unsigned cross=0; cross<2; cross++) {
         next.pc=cross ? 0x2010 : 0x1010;
         adjacent=adj; cross_page_direct=!cross;
         interrupt_check=false; option_int_opt=0;
         a.next_tb[0]=&next; a.next_tb[1]=missing ? NULL : &target;
         assert(tu_defer_flag_edge(&source,&next,a.next_tb[1])==2);
         tu.flags=2; count=label_id=0;
         IR2_OPND cond={0,0}, inv={IR2_OPND_INV,0}, label={0,100};
         IR1_INST branch={source.pc,source.pc+2};
         add_tu(LISA_BEQZ,cond,inv,label,&branch);
         execute(false,0,0); execute(true,1,1);
         assert(!tu.flags);
         /* Constant patterns must not lose or spuriously generate flags. */
         tu.flags=2; count=label_id=0;
         add_tu(LISA_BEQZ,inv,inv,label,&branch);
         execute(true,1,1);
         tu.flags=2; count=label_id=0;
         add_tu(LISA_BEQZ,cond,inv,inv,&branch);
         execute(false,0,0);
       }
      }
    }

    IR1_INST hot_code[] = {
        {.opcode=X86_INS_MOV, .nr=2, .operands={GPR, IMM}},
        {.opcode=X86_INS_CMP, .nr=2, .operands={GPR, IMM}, .flags={0, __ALL_EFLAGS}},
    };
    next.icount = 2;
    b.ir1 = hot_code;
    target.member = true;
    adjacent = profiled_cold = true;
    assert(tu_defer_flag_edge(&source,&next,&target)==2);
    profiled_cold = false;
    assert(!tu_defer_flag_edge(&source,&next,&target));
    profiled_cold = true;
    adjacent = false;
    assert(!tu_defer_flag_edge(&source,&next,&target));
    adjacent = true;
    hot_code[0].operands[1] = MEM;
    assert(!tu_defer_flag_edge(&source,&next,&target));
    hot_code[0].operands[1] = IMM;
    hot_code[1].operands[1] = MEM;
    assert(!tu_defer_flag_edge(&source,&next,&target));
    hot_code[1].operands[1] = IMM;
    hot_code[1].prefix = 1;
    assert(!tu_defer_flag_edge(&source,&next,&target));
    hot_code[1].prefix = 0;
    hot_code[1].flags.def = 31;
    assert(!tu_defer_flag_edge(&source,&next,&target));
    hot_code[1].flags = (IR1_EFLAG_USEDEF){1, __ALL_EFLAGS};
    assert(!tu_defer_flag_edge(&source,&next,&target));
    puts("PASS cold flags: both edges, constants, IRQ/page guards, safe local overwrite");
}
"""
with tempfile.TemporaryDirectory(prefix='cold-flags-') as tmp:
    c, exe = Path(tmp) / 'test.c', Path(tmp) / 'test'
    c.write_text(harness)
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) +
                   ['-std=gnu11', '-O2', '-Wall', '-Werror', str(c), '-o', str(exe)],
                   check=True)
    subprocess.run([str(exe)], check=True)
