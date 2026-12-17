#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise production sparse-TU deferral and cold check/IRQ/fallback ordering."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[4]
source = (root / 'target/i386/latx/translator/sys-eob.c').read_text()

def function(name):
    start = source.index('static ' + name)
    return source[start:source.index('\n}', start) + 2]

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
#define LISA_B 1
#define g_new0(T, n) ((T *)calloc(n, sizeof(T)))
typedef uintptr_t ADDR;
typedef struct { int val; } IR2_OPND;
typedef struct { bool branch; } IR1_INST;
typedef struct TranslationBlock TB;
typedef struct { TB *next_tb[2]; } Side;
struct TranslationBlock { bool tier_hot, tier_aot_cold, member; Side *s_data; };
typedef TB TranslationBlock;
typedef struct { struct HrasDirectCall *hras_direct_call; bool hras_long_checks; } TRANSLATION_DATA;
typedef struct {
    TRANSLATION_DATA *tr_ctx;
    TB *curr_tb;
    unsigned witness;
    bool hot_conditional_exit;
} ExitTBContext;
typedef struct {
    bool deferred_tu_cold_exit, emitted_interrupt_check;
    bool loaded_tb_addr, saved_next_eip;
} ExitTBEmitState;
typedef struct { unsigned ef_valid, witness; } FlagRecipe;
static struct { FlagRecipe eflag_opt_data; } tu_storage;
#define tu_data (&tu_storage)
#define TU_EFLAG_OPT_VALID(tu) ((tu)->eflag_opt_data.ef_valid)
#define TU_EFLAG_OPT_GEN(tu) do { assert((tu)->eflag_opt_data.witness == 42); \
    (tu)->eflag_opt_data.ef_valid = 0; events[count++] = 8; } while (0)
typedef struct HrasDirectCall {
    ExitTBContext ctx;
    ExitTBEmitState state;
    IR2_OPND cold;
    int succ_id;
    bool outlined_check;
    bool local_irq;
    FlagRecipe cold_flags;
} HrasDirectCall;
static bool in_aot_translate;
static bool ir1_is_branch(IR1_INST *i) { return i->branch; }
static bool tb_is_in_tb_list(TB *tb) { return tb->member; }
static unsigned labels, count;
static int events[8];
static IR2_OPND la_new_label(void) { return (IR2_OPND){++labels}; }
static void la_out1(int op, IR2_OPND *label)
{ assert(op == LISA_B && label->val); events[count++] = 1; }
static void la_label(IR2_OPND label)
{ assert(label.val); events[count++] = 2; }
static IR2_OPND latxs_ra_alloc_dbt_arg1(void) { return (IR2_OPND){24}; }
static void latxs_tr_exit_tb_set_cp_label(TB *tb, int succ, const char *name)
{ assert(tb && succ >= 0 && succ < 2 && name); events[count++] = 3; }
static void latxs_tr_exit_tb_emit_tu_check_stub(const ExitTBContext *ctx,
        ExitTBEmitState *state, IR2_OPND *tbptr, ADDR addr, int succ)
{
    assert(ctx->curr_tb == (TB *)addr && ctx->witness == 0x1234);
    assert(!state->deferred_tu_cold_exit && tbptr->val == 24);
    assert(ctx->tr_ctx->hras_direct_call->succ_id == succ);
    state->loaded_tb_addr = true;
    events[count++] = 4;
}
static void latxs_ir2_interrupt_set_label(TB *tb, int succ)
{ assert(tb && succ >= 0 && succ < 2); events[count++] = 5; }
static void tu_emit_fixed_target_branch(TB *tb)
{ assert(tb); events[count++] = 9; }
static void latxs_tr_exit_tb_emit_direct_action(const ExitTBContext *ctx,
        const ExitTBEmitState *state, IR2_OPND *ptr, ADDR addr,
        IR1_INST *branch, int succ)
{
    assert(ctx->curr_tb == (TB *)addr && branch->branch && ptr->val == 24);
    assert(succ == ctx->tr_ctx->hras_direct_call->succ_id);
    assert(!state->deferred_tu_cold_exit && state->saved_next_eip);
    if (ctx->tr_ctx->hras_direct_call->outlined_check)
        assert(state->loaded_tb_addr);
    events[count++] = 6;
}
'''
harness += r'''
static void latxs_tr_exit_tb_prepare_direct_interrupt(ExitTBContext *ctx,
        ExitTBEmitState *state, IR1_INST *branch, int succ)
{ assert(!ctx->hot_conditional_exit && branch && succ == 1);
  state->emitted_interrupt_check = true; events[count++] = 7; }
'''
harness += full_tier + "\n"
harness += function('bool tu_outline_hot_check(')
harness += '\n' + function('void latxs_tr_gen_deferred_direct_exit(')
harness += r'''
int main(void)
{
    TB local = {0};
    TRANSLATION_DATA local_td = {0};
    IR1_INST local_branch = {.branch=true};
    HrasDirectCall local_call = {.ctx={.tr_ctx=&local_td, .curr_tb=&local,
        .witness=0x1234}, .state={.saved_next_eip=true}, .cold={1},
        .succ_id=1, .local_irq=true, .cold_flags={2,42}};
    local_td.hras_direct_call = &local_call;
    latxs_tr_gen_deferred_direct_exit(&local_call, &local, &local_branch);
    /* Flags precede both the IRQ exit and the fixed local continuation. */
    int local_expected[] = {2, 8, 7, 9, 5, 6};
    assert(count == 6 && !memcmp(events, local_expected, sizeof(local_expected)));
    for (int aot = 0; aot < 2; aot++) {
    for (int succ = 0; succ < 2; succ++) {
        Side side = {0};
        TB tb = {.tier_hot = true, .s_data = &side};
        TB other = {.member = true};
        TRANSLATION_DATA td = {0};
        IR1_INST branch = {.branch = true};
        ExitTBContext ctx = {.tr_ctx = &td, .curr_tb = &tb, .witness = 0x1234};
        side.next_tb[succ ^ 1] = &other;
        for (int reject = 0; reject < 7; reject++) {
            ExitTBEmitState state = {0};
            tb.tier_aot_cold = false;
            tb.tier_hot = reject != 0;
            if (reject == 1) continue; /* Test AOT as an eligible mode below. */
            branch.branch = reject != 2;
            td.hras_direct_call = reject == 3 ? (void *)1 : NULL;
            side.next_tb[succ ^ 1] = reject == 4 ? NULL : &other;
            other.member = reject != 5;
            td.hras_long_checks = reject == 6;
            count = 0;
            assert(!tu_outline_hot_check(&ctx, &state, &branch, succ));
            assert(!count && !state.deferred_tu_cold_exit);
            assert(td.hras_direct_call == (reject == 3 ? (void *)1 : NULL));
        }
        branch.branch = other.member = true;
        tb.tier_hot = !aot;
        tb.tier_aot_cold = aot;
        in_aot_translate = aot;
        side.next_tb[succ ^ 1] = &other;
        td.hras_direct_call = NULL;
        td.hras_long_checks = false;
        ExitTBEmitState state = {0};
        count = 0;
        assert(tu_outline_hot_check(&ctx, &state, &branch, succ));
        assert(count == 1 && events[0] == 1 && state.deferred_tu_cold_exit);
        HrasDirectCall *cold = td.hras_direct_call;
        assert(cold && cold->outlined_check && cold->succ_id == succ);
        assert(cold->ctx.curr_tb == &tb && cold->ctx.witness == 0x1234);
        for (int irq = 0; irq < 2; irq++) {
            cold->state = (ExitTBEmitState){.emitted_interrupt_check = irq,
                                          .saved_next_eip = true};
            count = 0;
            latxs_tr_gen_deferred_direct_exit(cold, &tb, &branch);
            int expected[] = {2, 3, 4, 5, 6};
            assert(count == (irq ? 5 : 4));
            for (unsigned i = 0; i < count; i++)
                assert(events[i] == expected[i + (!irq && i == 3)]);
        }
        if (succ == 1) {
            cold->ctx.hot_conditional_exit = true;
            cold->state = (ExitTBEmitState){.saved_next_eip = true};
            count = 0;
            latxs_tr_gen_deferred_direct_exit(cold, &tb, &branch);
            int expected[] = {2, 7, 3, 4, 5, 6};
            assert(count == 6);
            for (unsigned i = 0; i < count; i++) assert(events[i] == expected[i]);
            cold->ctx.hot_conditional_exit = false;
        }
        cold->cold_flags = (FlagRecipe){2, 42};
        tu_data->eflag_opt_data = (FlagRecipe){1, 99};
        cold->state = (ExitTBEmitState){.saved_next_eip = true};
        count = 0;
        latxs_tr_gen_deferred_direct_exit(cold, &tb, &branch);
        assert(count == 5 && events[0] == 2 && events[1] == 8);
        assert(tu_data->eflag_opt_data.ef_valid == 1 &&
               tu_data->eflag_opt_data.witness == 99);
        cold->cold_flags.ef_valid = 0;
        /* The existing HRAS descriptor keeps its original no-check tail. */
        cold->outlined_check = false;
        cold->state = (ExitTBEmitState){.emitted_interrupt_check = true,
                                      .saved_next_eip = true};
        count = 0;
        latxs_tr_gen_deferred_direct_exit(cold, &tb, &branch);
        assert(count == 3 && events[0] == 2 && events[1] == 5 && events[2] == 6);
        free(cold);
    }
    }
}
'''
with tempfile.TemporaryDirectory(prefix='outline-check-') as tmp:
    c, exe = Path(tmp) / 'test.c', Path(tmp) / 'test'
    c.write_text(harness)
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) +
                   ['-std=gnu11', '-O2', '-Wall', '-Werror', str(c), '-o', str(exe)],
                   check=True)
    subprocess.run([str(exe)], check=True)
print('PASS: both cold edges; context, generation check, IRQ and fallback order')
