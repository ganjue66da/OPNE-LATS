#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Execute production sampling: blocked admission must retain periodic CFGs."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[4]
source = (root / 'target/i386/latx/sys-hotness.c').read_text()

def function(signature):
    start = source.index(signature)
    return source[start:source.index('\n}', start) + 2]

harness = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include "latx-hotness.h"
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define CF_INVALID 1u
#define CF_NO_ACTIVE 2u
#define IS_AOT_TB 8u
#define CR4_PCIDE_MASK (1u << 17)
#define TB_EXIT_IDX1 1
#define HF_CS64_MASK (1u << 15)
#define QEMU_CLOCK_REALTIME 0
#define qatomic_read(p) (*(p))
#define qatomic_set(p, v) (*(p) = (v))
#define QEMU_LOCK_GUARD(p) ((void)(p))
typedef struct TranslationBlock TranslationBlock;
typedef struct { TranslationBlock *next_tb[2]; } Side;
struct TranslationBlock { LatxHotBlock block; bool quicktrans, tier_aot_cold;
    unsigned cflags, bool_flags, flags; uint32_t tier_exec_count; Side *s_data; };
typedef struct { uint64_t cr[8]; } CPUX86State;
struct LatxHotCPU { uint64_t generation; };
typedef struct { CPUX86State *env_ptr; struct LatxHotCPU hot; } CPUState;
typedef struct { uint64_t dropped, captured, counter_hits, chained, boundary,
    filtered, sample_ns; } Stats;
typedef struct { LatxHotTable table; LatxHotPolicy policy; Stats stats;
    int lock; unsigned compute_samples; uint64_t last_fast_ns, last_graph_ns; } HotProfiler;
static HotProfiler *profiler;
static bool counter_enabled=true, option_tiered=true, trace_samples;
static bool admission_ready, counter_fast_select=true, cover_aot;
static uint64_t now_ns;
static unsigned snapshots, submissions, compute_samples;
static uint64_t qemu_clock_get_ns(int kind) { (void)kind; return now_ns; }
static struct LatxHotCPU *latxs_hot_state(CPUState *cpu) { return &cpu->hot; }
static uint64_t hot_epoch(HotProfiler *p, uint64_t now)
{ (void)p; return now/LATX_HOT_WINDOW_NS; }
static unsigned tb_cflags(const TranslationBlock *tb) { return tb->cflags; }
static bool tb_is_tu(const TranslationBlock *tb) { return tb->block.optimized; }
static bool aot_hot_coverage_enabled(void) { return cover_aot; }
static void hot_compute_sample(HotProfiler *p, uint64_t cr3, uint64_t now,
                               bool quicktrans)
{
    assert(p == profiler && cr3 == 0x1000 && now == now_ns && quicktrans);
    compute_samples++;
}
static void hot_counter_backoff(TranslationBlock *tb) { (void)tb; }
static void latxs_tier_sample(const TranslationBlock *tb, bool timed)
{ (void)tb; (void)timed; }
static bool latxs_tier_ready(uint64_t now, uint32_t budget)
{ (void)now; (void)budget; return admission_ready; }
static uintptr_t tb_tu_identity(const TranslationBlock *tb)
{ return tb->block.optimized ? (uintptr_t)tb : 0; }
static bool hot_snapshot(CPUX86State *env, const TranslationBlock *tb,
                         LatxHotKey key, LatxHotBlock *block)
{
    (void)env; snapshots++;
    *block=tb->block;
    block->key=key; block->key.token=(uintptr_t)tb;
    return true;
}
static void hot_log_candidate(uint64_t epoch, const LatxHotCandidate *candidate)
{ (void)epoch; (void)candidate; }
static void latxs_tier_select_one(CPUState *cpu,
    const LatxHotCandidate *candidate, uint32_t budget)
{ (void)cpu; (void)budget; assert(candidate->count); submissions++; }
''' + function('static void hot_graph_observe(') + function('void latxs_hot_sample(') + r'''
int main(void)
{
    static HotProfiler p;
    CPUX86State env={0}; env.cr[3]=0x1000;
    CPUState cpu={.env_ptr=&env,.hot={.generation=1}};
    Side side={0};
    TranslationBlock old={.s_data=&side}, fresh={.quicktrans=true,.s_data=&side};
    old.block=(LatxHotBlock){.pc=0x1000,.instructions=4,.eligible=true,
        .optimized=true,.owner=(uintptr_t)&old,.executions=LATX_HOT_EXEC_COUNT,
        .links={(uintptr_t)&fresh,0}};
    fresh.block=(LatxHotBlock){.pc=0x1010,.instructions=4,.eligible=true,
        .executions=LATX_HOT_EXEC_COUNT,.links={(uintptr_t)&old,0}};
    profiler=&p; p.table.generation=1;
    p.policy=(LatxHotPolicy)LATX_HOT_POLICY_DEFAULT;
    now_ns=10000000;
    LatxHotKey key={(uintptr_t)&old,env.cr[3],1};
    LatxHotCandidate candidate;

    /* A pending batch/full queue/exhausted budget must not suppress a timed
     * old-TU graph. The fresh successor still supplies measured frequency
     * and can later grow the complete old owner. No admission runs now. */
    admission_ready=false;
    latxs_hot_sample(&cpu,&old,&old,0,true);
    assert(snapshots==3 && submissions==0 && p.stats.captured==1);
    assert(latx_hot_candidate(&p.table,key,0,&p.policy,&candidate));
    assert(candidate.count==2 && candidate.heat_ns==LATX_HOT_SAMPLE_NS);
    assert(candidate.executions==LATX_HOT_EXEC_COUNT); /* Only the live counter. */

    /* The normal five-millisecond capture bound still applies while blocked. */
    snapshots=0; now_ns+=1000000;
    latxs_hot_sample(&cpu,&old,&old,0,true);
    assert(snapshots==1 && submissions==0);

    /* Frequency-only observations also retain periodic graph metadata, but
     * cannot spend the first immediate attempt until admission is ready. */
    latx_hot_reset(&p.table); cpu.hot.generation=p.table.generation;
    old.block.optimized=false; old.block.owner=0; old.quicktrans=true;
    snapshots=0; now_ns+=5000000;
    latxs_hot_sample(&cpu,&old,&old,LATX_HOT_COUNTER_EXIT,false);
    assert(snapshots==3 && submissions==0);
    key.generation=p.table.generation;
    assert(latx_hot_start_fast(&p.table,key));
    admission_ready=true; snapshots=0; now_ns+=2000000;
    latxs_hot_sample(&cpu,&old,&old,LATX_HOT_COUNTER_EXIT,false);
    assert(snapshots==3 && submissions==1);
    /* Periodic-only selection must keep observing, without making a
     * single counter exit submit work by itself. */
    counter_fast_select=false; now_ns+=5000000; snapshots=0;
    p.compute_samples=1;
    old.flags=HF_CS64_MASK;
    latxs_hot_sample(&cpu,&old,&old,LATX_HOT_COUNTER_EXIT,false);
    assert(snapshots==3 && submissions==1 && compute_samples==1);
    /* Native time samples inform the save without touching QT counters or
     * creating new evidence for already optimized or loaded code. */
    TranslationBlock plain={0};
    plain.block=(LatxHotBlock){.pc=0x1020,.instructions=4};
    latxs_hot_sample(&cpu,&plain,&plain,0,true);
    assert(plain.tier_exec_count==0);
    cover_aot=true;
    latxs_hot_sample(&cpu,&plain,&plain,0,false);
    assert(plain.tier_exec_count==0);
    latxs_hot_sample(&cpu,&plain,&plain,0,true);
    assert(plain.tier_exec_count==1);
    plain.bool_flags=IS_AOT_TB;
    latxs_hot_sample(&cpu,&plain,&plain,0,true);
    assert(plain.tier_exec_count==1);
    plain.bool_flags=0; plain.quicktrans=true;
    latxs_hot_sample(&cpu,&plain,&plain,0,true);
    assert(plain.tier_exec_count==1);
    plain.quicktrans=false; plain.block.optimized=true;
    latxs_hot_sample(&cpu,&plain,&plain,0,true);
    assert(plain.tier_exec_count==1);
    puts("PASS sampling/admission: blocked planning retains timed and counter CFGs, old-owner growth, cadence and first proof");
}
'''
with tempfile.TemporaryDirectory(prefix='sampling-admission-') as tmp:
    c, exe = Path(tmp) / 'test.c', Path(tmp) / 'test'
    c.write_text(harness)
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) +
                   ['-std=gnu11', '-O2', '-Wall', '-Werror', '-I',
                    str(root / 'target/i386/latx/include'), str(c),
                    str(root / 'target/i386/latx/hotness.c'), '-o', str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
