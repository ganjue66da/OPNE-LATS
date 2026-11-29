/*
 * SPDX-FileCopyrightText: 2024-2026 LATS Project Authors
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef _LATX_CONFIG_H_
#define _LATX_CONFIG_H_

#include "latx-types.h"
#include "qemu/osdep.h"
#include "exec/exec-all.h"
#include "latx-tb-trace-sys.h"
#include "./error.h"
#include "latx/include/latx-hamt-counter.h"
#include "latx/include/latx-tb-counter.h"
#include "latx/include/latx-cp-counter.h"
#include "latx/include/latx-intb-counter.h"

/* for pcrel, during translate, only get tb->pc from env*/
target_ulong get_eip_cpu_state(TranslationBlock *tb);

void latx_tb_set_jmp_target(struct TranslationBlock *, int, struct TranslationBlock *);
#if defined(CONFIG_LATX_TU) && defined(CONFIG_SOFTMMU)
void *latxs_aot_direct_call_entry(struct TranslationBlock *, int,
                                  struct TranslationBlock *);
const void *latxs_aot_direct_call_replay(struct TranslationBlock *,
                                         struct TranslationBlock *, bool,
                                         uint32_t *, uint32_t *);
const void *latxs_aot_linked_call_replay(struct TranslationBlock *,
                                         struct TranslationBlock *);
const void *latxs_aot_ordinary_jump_replay(struct TranslationBlock *,
                                           struct TranslationBlock *);
#endif
void latx_tb_reset_jmp_target(struct TranslationBlock *, int);

#include "latx-sys-env-init-func.h"
void latxs_lsenv_switch(CPUArchState *env);
/* For Functions defined in latx and used outside */
//int target_latxs_static_codes(void *code_ptr);
#include "latx-sys-static-codes-func.h"
#ifdef CONFIG_LATX_QUICKTRANS
/* Quicktrans selected the native emitter before writing any code. */
#define LATXS_QT_NATIVE_RAS (-5)
#endif
int target_latxs_host(CPUState *cpu, TranslationBlock *tb,
        int max_insns, void *code_highwater, int *search_size,
        void *host_pc);
//#include "latx-sys-tb-exec-func.h"
static inline void latxs_before_exec_tb(CPUState *cpu, TranslationBlock *tb)
{
    __attribute__((__unused__)) CPUX86State *env = cpu->env_ptr;

    lsassertm(env->is_fcsr_simd == 0, "fcsr simd %s\n", __func__);

#ifdef CONFIG_LATX_PRINT
    tb_counter_print_before_tb();
    cp_counter_print_before_tb();
    intb_counter_print_before_tb();
#if defined(CONFIG_SOFTMMU)
    hamt_ipi_counter_print_before_tb(cpu->cpu_index);
    hamt_tlbrefill_counter_print_before_tb(cpu->cpu_index);
#endif
#endif

    latxs_tb_trace(env, tb, 0);
}

static inline void latxs_after_exec_tb(CPUState *cpu, TranslationBlock *tb)
{
}
void latxs_fix_after_excp_or_int(CPUState *cpu);

void latxs_update_fcsr(void *env);

/* This is used in target/i386/fpu_helper.c */
int latxs_get_top_bias_from_env(CPUX86State *env);

#endif /* _LATX_CONFIG_H_ */
