#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the production timer and invocation sequence across live CPL changes."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[4]
source = (root / 'target/i386/latx/sys-hotness.c').read_text()

def function(name):
    start = source.index(name + '(')
    start = source.rfind('\n', 0, start) + 1
    brace = source.index('{', start)
    depth = 1
    end = brace + 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end]

harness = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#define HOT_RUNNING 1ULL
#define HOT_REQUESTED 2ULL
#define HOT_SEQ_STEP 4ULL
#define HOT_STATE_MASK (HOT_RUNNING | HOT_REQUESTED)
#define HF_CPL_MASK 3
#define LATX_HOT_SAMPLE_NS 10000000u
#define qatomic_read(p) (*(p))
#define qatomic_set(p,v) (*(p)=(v))
#define qatomic_store_release(p,v) (*(p)=(v))
#define qatomic_cmpxchg(p,o,n) __sync_val_compare_and_swap((p),(o),(n))
#define qatomic_xchg(p,v) __sync_lock_test_and_set((p),(v))
#define QEMU_CLOCK_REALTIME 0
struct CPUState;
struct LatxHotCPU {
    uint64_t run, generation;
    struct CPUState *cpu;
    void *timer;
    uint32_t jitter;
};
typedef struct { uint32_t hflags; } CPUX86State;
typedef struct CPUState {
    CPUX86State *env_ptr;
    struct LatxHotCPU state;
    unsigned exits;
} CPUState;
typedef struct {
    int lock;
    uint64_t generation;
    struct { uint64_t requests; } stats;
} HotProfiler;
static HotProfiler storage, *profiler = &storage;
static bool latxs_hot_exact_timing = true;
static struct LatxHotCPU *latxs_hot_state(CPUState *cpu) { return &cpu->state; }
static int64_t qemu_clock_get_ns(int clock) { return 1000000000; }
static void qemu_mutex_lock(int *lock) { }
static void qemu_mutex_unlock(int *lock) { }
static void lats_request_tb_exit(CPUState *cpu) { cpu->exits++; }
static void hot_report(CPUState *cpu, HotProfiler *p) { }
static void latxs_tier_drain_fast(CPUState *cpu, uint64_t now) { }
static void timer_mod_ns(void *timer, int64_t now) { }
""" + '\n'.join(function(n) for n in
                   ('hot_tick', 'latxs_hot_enter', 'latxs_hot_leave')) + r"""
int main(void)
{
    CPUX86State env = {0};
    CPUState cpu = { .env_ptr = &env };
    cpu.state.cpu = &cpu;
    storage.generation = 7;
    latxs_hot_enter(&cpu);
    assert(cpu.state.generation == 7);
    hot_tick(&cpu.state);
    assert(!cpu.exits && !storage.stats.requests);
    /* A fast IRET can switch to CPL3 inside this same invocation. */
    env.hflags = 3;
    hot_tick(&cpu.state);
    assert(cpu.exits == 1 && storage.stats.requests == 1);
    hot_tick(&cpu.state);
    assert(cpu.exits == 1); /* No duplicate request. */
    assert(latxs_hot_leave(&cpu));
    hot_tick(&cpu.state);
    assert(cpu.exits == 1); /* A completed invocation cannot be sampled. */
    latxs_hot_enter(&cpu);
    assert(!latxs_hot_leave(&cpu)); /* No old request crosses the boundary. */
    /* A user entry can switch back to kernel code before its timer fires. */
    latxs_hot_enter(&cpu);
    env.hflags = 0;
    hot_tick(&cpu.state);
    assert(cpu.exits == 1 && !latxs_hot_leave(&cpu));
    for (unsigned cpl = 1; cpl < 3; cpl++) {
        env.hflags = cpl;
        latxs_hot_enter(&cpu);
        hot_tick(&cpu.state);
        assert(!latxs_hot_leave(&cpu));
    }
    env.hflags = 3;
    latxs_hot_enter(&cpu);
    hot_tick(&cpu.state);
    assert(cpu.exits == 2 && storage.stats.requests == 2);
    assert(latxs_hot_leave(&cpu));
    profiler = NULL;
    hot_tick(&cpu.state);
    assert(cpu.exits == 2);
    puts("PASS sampling window: live CPL, transitions, sequence and no duplicate credit");
}
"""
with tempfile.TemporaryDirectory(prefix='sampling-window-') as tmp:
    c, exe = Path(tmp) / 'test.c', Path(tmp) / 'test'
    c.write_text(harness)
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) +
                   ['-std=gnu11', '-O2', '-Wall', '-Werror', str(c), '-o', str(exe)],
                   check=True)
    subprocess.run([str(exe)], check=True)
