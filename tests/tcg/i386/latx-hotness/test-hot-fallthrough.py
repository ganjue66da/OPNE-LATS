#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Execute production hot-branch emission and cold-branch range validation."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
root = Path(__file__).resolve().parents[4]
src = (root / 'target/i386/latx/translator/sys-eob.c').read_text()
def extract(signature):
    start = src.index(signature)
    return src[start:src.index('\n}', start) + 2]
header = (root / 'include/exec/translation-block.h').read_text()
start = header.index('static inline bool latxs_tu_full_tier(')
full_tier = header[start:header.index('\n}', start) + 2]
harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#define CONFIG_SOFTMMU 1
#define qatomic_read(p) (*(p))
#define g_assert assert
#define g_new0(type, n) ((type *)calloc(n, sizeof(type)))
#define TBLINK_STUB_DIRECT 1
#define CF_PCREL 1
#define INV -1
#define LISA_LABEL 0
#define JCC 5
static int expected_succ;
#define IRQ_CHECK_BLOCK_END 2
static int option_int_opt = IRQ_CHECK_BLOCK_END;
#define ADDR uintptr_t
typedef int IR2_OPCODE;
typedef struct { int val; } IR2_OPND;
typedef struct { bool branch; } IR1_INST;
typedef struct TranslationBlock TB;
typedef TB TranslationBlock;
typedef struct { TB *next_tb[2]; } Side;
struct TranslationBlock { bool tier_hot, tier_aot_cold, member; unsigned cflags; Side *s_data; };
typedef struct { struct HrasDirectCall *hras_direct_call; bool hras_long_checks; } TD;
typedef struct { TB *curr_tb; TD *tr_ctx; bool allow_tb_link, target_is_indirect,
    target_in_current_tu, hot_conditional_exit; } ExitTBContext;
typedef struct { bool deferred_tu_cold_exit, emitted_interrupt_check;
    unsigned hras_check_bits; int tblink_stub_mode; IR2_OPND interrupt_source, interrupt_target,
    hras_check_source, tu_generation_fallback; } ExitTBEmitState;
typedef struct { unsigned ef_valid, witness; } FlagRecipe;
static struct { FlagRecipe eflag_opt_data; } tu_storage;
#define tu_data (&tu_storage)
#define TU_EFLAG_OPT_VALID(tu) ((tu)->eflag_opt_data.ef_valid)
#define TU_EFLAG_OPT_GEN(tu) do { assert((tu)->eflag_opt_data.witness == 42); \
    (tu)->eflag_opt_data.ef_valid = 0; events[count++] = 8; } while (0)
typedef struct HrasDirectCall { ExitTBContext ctx; ExitTBEmitState state;
    IR2_OPND cold; int succ_id; bool outlined_check, local_irq;
    IR2_OPND conditional_source; unsigned conditional_bits;
    FlagRecipe cold_flags; } HrasDirectCall;
static bool in_aot_translate, breakpoint_hit, uses_check = true;
static bool profiled_cold, adjacent, irq_eligible, direct_eligible;
static ExitTBContext context;
static HrasDirectCall descriptor;
static unsigned count, labels;
static struct { int opcode, lhs, rhs, label; } events[8];
static bool latxs_ir2_opnd_is_inv(const IR2_OPND *v) { return v->val == INV; }
static IR2_OPND la_new_label(void) { return (IR2_OPND){++labels}; }
static void la_label(IR2_OPND v) { events[count++].label = v.val; }
static void latxs_append_ir2_opnd2(int op, IR2_OPND *c, IR2_OPND *l)
{ events[count].opcode = op; events[count].lhs = c->val;
  events[count++].label = l->val; }
static void latxs_append_ir2_opnd3(int op, IR2_OPND *a, IR2_OPND *b, IR2_OPND *l)
{ events[count].rhs = b->val; latxs_append_ir2_opnd2(op, a, l); }
static bool cpu_hit_breakpoint(void) { return breakpoint_hit; }
static unsigned tb_cflags(TB *tb) { return tb->cflags; }
static bool ir1_is_branch(IR1_INST *i) { return i->branch; }
static bool tb_is_in_tb_list(TB *tb) { return tb->member; }
static bool latxs_tu_aot_cold_backedge(TB *tb) { return profiled_cold; }
static bool tb_is_adjacent(TB *tb, TB *other) { return adjacent; }
static bool tu_local_irq_branch_eligible(const ExitTBContext *ctx,
        IR1_INST *branch, int succ)
{ return ctx->target_in_current_tu && branch->branch && succ == 1 && irq_eligible; }
static bool latxs_tr_exit_tb_tu_cold_exit_eligible(const ExitTBContext *ctx,
        const ExitTBEmitState *state, int succ)
{ return state->tblink_stub_mode == TBLINK_STUB_DIRECT && direct_eligible; }
static bool latxs_tr_exit_tb_uses_tu_check(ExitTBContext *ctx)
{ return uses_check && !ctx->target_is_indirect && !ctx->target_in_current_tu; }
static ExitTBContext latxs_tr_exit_tb_context(IR1_INST *b, int s)
{ assert(b && s == expected_succ); return context; }
static IR2_OPND latxs_ra_alloc_dbt_arg1(void) { return (IR2_OPND){24}; }
static void latxs_tr_exit_tb_prepare(ExitTBContext *ctx, ExitTBEmitState *state,
        IR2_OPND *ptr, ADDR addr, IR1_INST *branch, int succ)
{ assert(ctx->hot_conditional_exit && ptr->val == 24 && (TB *)addr == ctx->curr_tb);
  assert(branch->branch && succ == expected_succ && !state->emitted_interrupt_check);
  descriptor = (HrasDirectCall){.ctx = *ctx, .cold = la_new_label(),
      .outlined_check = true, .succ_id = succ};
  ctx->tr_ctx->hras_direct_call = &descriptor;
  state->deferred_tu_cold_exit = true; }
static void latxs_tr_exit_tb_finish(ExitTBContext *ctx, ExitTBEmitState *state,
        IR2_OPND *ptr, ADDR addr, IR1_INST *branch, int succ)
{ assert((ctx->hot_conditional_exit || ctx->target_in_current_tu) &&
         ptr->val == 24 && (TB *)addr == ctx->curr_tb);
  assert(branch->branch && succ == expected_succ && state->deferred_tu_cold_exit);
  HrasDirectCall *call = ctx->tr_ctx->hras_direct_call;
  call->state = *state; call->state.deferred_tu_cold_exit = false; }
'''
harness += full_tier + "\n"
harness += extract('bool latxs_tr_generate_hot_conditional_exit(')
harness += '\n' + extract('bool latxs_hras_direct_checks_fit(')
harness += r'''
int main(void)
{
    TB next = {.member = true}; Side side = {{&next, NULL}};
    TB tb = {.tier_hot = true, .s_data = &side}; TD td = {0};
    IR1_INST branch = {.branch = true};
    for (expected_succ = 0; expected_succ < 2; expected_succ++) {
    side.next_tb[expected_succ ^ 1] = &next;
    for (int aot = 0; aot < 2; aot++) {
    for (int unary = 0; unary < 2; unary++) {
        for (int reject = 0; reject <= 13; reject++) {
            context = (ExitTBContext){.curr_tb = &tb, .tr_ctx = &td,
                .allow_tb_link = reject != 2, .target_is_indirect = reject == 5,
                .target_in_current_tu = reject == 6};
            if (reject == 1) continue; /* Test AOT as an eligible mode below. */
            tb.tier_aot_cold = false;
            tb.tier_hot = reject != 0;
            breakpoint_hit = reject == 3;
            tb.cflags = reject == 4 ? CF_PCREL : 0;
            uses_check = reject != 7; branch.branch = reject != 8;
            td.hras_direct_call = reject == 9 ? (void *)1 : NULL;
            td.hras_long_checks = reject == 10;
            side.next_tb[expected_succ ^ 1] = reject == 11 ? NULL : &next;
            next.member = reject != 12; count = 0;
            option_int_opt = reject == 13 ? 3 : IRQ_CHECK_BLOCK_END;
            assert(!latxs_tr_generate_hot_conditional_exit(&branch, expected_succ, JCC,
                (IR2_OPND){8}, (IR2_OPND){unary ? INV : 9}));
            assert(count == 0);
        }
        option_int_opt = IRQ_CHECK_BLOCK_END;
        in_aot_translate = aot;
        next.member = branch.branch = uses_check = true;
        tb.tier_hot = !aot;
        tb.tier_aot_cold = aot;
        side.next_tb[expected_succ ^ 1] = &next;
        td.hras_direct_call = NULL; td.hras_long_checks = false;
        context = (ExitTBContext){.curr_tb=&tb, .tr_ctx=&td, .allow_tb_link=true};
        tu_data->eflag_opt_data = (FlagRecipe){expected_succ ? 2 : 1, 42};
        assert(latxs_tr_generate_hot_conditional_exit(&branch, expected_succ, JCC,
            (IR2_OPND){8}, (IR2_OPND){unary ? INV : 9}));
        /* One original-polarity Jcc, no unconditional skip or inline IRQ. */
        assert(count == 2 && events[0].opcode == LISA_LABEL);
        assert(events[1].opcode == JCC && events[1].lhs == 8);
        assert(events[1].label == descriptor.cold.val);
        if (!unary) assert(events[1].rhs == 9);
        assert(descriptor.conditional_bits == (unary ? 21 : 16));
        assert(descriptor.cold_flags.ef_valid == (expected_succ ? 2 : 1) &&
               descriptor.cold_flags.witness == 42);
    }
    }
    }
    expected_succ = 1;
    side.next_tb[0] = &next;
    context = (ExitTBContext){.curr_tb=&tb, .tr_ctx=&td, .allow_tb_link=true,
        .target_in_current_tu=true};
    for (unsigned mask = 0; mask < 16; mask++) {
        td.hras_direct_call = NULL;
        profiled_cold = mask & 1;
        adjacent = mask & 2;
        irq_eligible = mask & 4;
        direct_eligible = mask & 8;
        tu_data->eflag_opt_data = (FlagRecipe){2, 42};
        count = 0;
        bool outlined = latxs_tr_generate_hot_conditional_exit(&branch, 1, JCC,
            (IR2_OPND){8}, (IR2_OPND){9});
        assert(outlined == (mask == 15));
        if (!outlined) {
            assert(!count && !td.hras_direct_call);
            continue;
        }
        HrasDirectCall *cold = td.hras_direct_call;
        assert(cold && cold->local_irq && !cold->outlined_check);
        assert(count == 2 && events[1].opcode == JCC && events[1].label == cold->cold.val);
        assert(cold->cold_flags.ef_valid == 2 && cold->cold_flags.witness == 42);
        free(cold);
    }
    int positions[16] = {0};
    void *calls[] = {&descriptor};
    descriptor = (HrasDirectCall){.cold = {2}, .conditional_source = {1}};
    for (int bits = 16; bits <= 21; bits += 5) {
        descriptor.conditional_bits = bits;
        int limit = 1 << (bits - 1);
        for (int delta = -1; delta <= 0; delta++) {
            positions[2] = limit + delta;
            assert(latxs_hras_direct_checks_fit(1, calls, positions) == (delta < 0));
        }
        positions[2] = 0; positions[1] = limit;
        assert(latxs_hras_direct_checks_fit(1, calls, positions));
        positions[1]++;
        assert(!latxs_hras_direct_checks_fit(1, calls, positions));
        positions[1] = 0;
    }
    descriptor.conditional_bits = 0;
    descriptor.state.emitted_interrupt_check = true;
    descriptor.state.interrupt_source.val = 1;
    descriptor.state.interrupt_target.val = 2;
    positions[2] = 32767;
    assert(latxs_hras_direct_checks_fit(1, calls, positions));
    positions[2]++;
    assert(!latxs_hras_direct_checks_fit(1, calls, positions));
    positions[2] = 0; positions[1] = 32768;
    assert(latxs_hras_direct_checks_fit(1, calls, positions));
    positions[1]++;
    assert(!latxs_hras_direct_checks_fit(1, calls, positions));
}
'''
with tempfile.TemporaryDirectory(prefix='hot-fallthrough-') as tmp:
    c, exe = Path(tmp) / 'test.c', Path(tmp) / 'test'
    c.write_text(harness)
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) +
                   ['-std=gnu11', '-O2', '-Wall', '-Werror', str(c), '-o', str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
print('PASS: original branch polarity, hot fallthrough, rejection gates, 16/21-bit and IRQ ranges')
