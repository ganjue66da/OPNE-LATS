#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run production dispatch with counters modified by a simulated peer vCPU."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[4]
source = (root / 'accel/tcg/cpu-exec.c').read_text()
start = source.index('static void cpu_loop_exec_tb(CPUState *cpu,')
production = source[start:source.index('\n}', start) + 2]
harness = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include "latx-hotness.h"
#define CONFIG_SOFTMMU 1
#define TB_EXIT_REQUESTED 3
#define CF_COUNT_MASK 0xffff
#define MIN(a,b) ((a)<(b)?(a):(b))
#define qatomic_read(p) (*(p))
#define cpu_neg(cpu) (&(cpu)->neg)
#define trace_exec_tb(tb,pc) ((void)(tb), (void)(pc))
typedef uint64_t vaddr;
typedef struct {
    uint32_t tier_exec_count, icount, cflags;
} TranslationBlock;
typedef struct {
    struct { union { int32_t u32; struct { uint16_t low, high; } u16; } icount_decr; } neg;
    int icount_budget, icount_extra, cflags_next_tb;
} CPUState;
static int exit_reason;
static uint32_t concurrent_count;
static bool use_icount;
static unsigned icount_updates;
static TranslationBlock returned;
static bool icount_enabled(void) { return use_icount; }
static void icount_update(CPUState *cpu) { (void)cpu; icount_updates++; }
static TranslationBlock *cpu_tb_exec(CPUState *cpu, TranslationBlock *tb,
                                     int *exit, const void *entry)
{
    (void)cpu; (void)tb; (void)entry;
    *exit = exit_reason;
    /* Another vCPU advanced the shared count before C could read it. */
    returned.tier_exec_count = concurrent_count;
    return &returned;
}
""" + production + r"""
int main(void)
{
    CPUState cpu = {0};
    TranslationBlock entered = {0}, *last;
    int actual;
    assert(LATX_HOT_COUNTER_EXIT != TB_EXIT_REQUESTED);
    use_icount = false;
    exit_reason = LATX_HOT_COUNTER_EXIT;
    for (unsigned n = 0; n < 8; n++) {
        concurrent_count = (uint32_t[]){0,1,255,256,257,1023,65535,UINT32_MAX}[n];
        last = &entered;
        cpu_loop_exec_tb(&cpu, &entered, 0x1234, &last, &actual, NULL);
        assert(actual == LATX_HOT_COUNTER_EXIT && last == NULL);
        assert(icount_updates == 0);
    }
    for (exit_reason = 0; exit_reason < 2; exit_reason++) {
        last = NULL;
        cpu_loop_exec_tb(&cpu, &entered, 0x1234, &last, &actual, NULL);
        assert(last == &returned && actual == exit_reason);
    }
    exit_reason = TB_EXIT_REQUESTED;
    cpu.neg.icount_decr.u32 = -1;
    last = &entered;
    cpu_loop_exec_tb(&cpu, &entered, 0x1234, &last, &actual, NULL);
    assert(last == NULL && icount_updates == 0);
    use_icount = true;
    cpu.neg.icount_decr.u32 = 0;
    cpu.icount_budget = 7;
    returned.icount = 16;
    returned.cflags = 0x10000;
    cpu_loop_exec_tb(&cpu, &entered, 0x1234, &last, &actual, NULL);
    assert(last == NULL && icount_updates == 1);
    assert(cpu.neg.icount_decr.u16.low == 7 && cpu.icount_extra == 0);
    assert(cpu.cflags_next_tb == 0x10007);
    puts("PASS counter dispatch: shared-count races, chained identity, IRQ and icount");
}
"""
with tempfile.TemporaryDirectory(prefix='counter-dispatch-') as tmp:
    c, exe = Path(tmp) / 'test.c', Path(tmp) / 'test'
    c.write_text(harness)
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) +
                   ['-std=gnu11', '-O2', '-Wall', '-Werror', '-I',
                    str(root / 'target/i386/latx/include'), str(c), '-o', str(exe)],
                   check=True)
    subprocess.run([str(exe)], check=True)
