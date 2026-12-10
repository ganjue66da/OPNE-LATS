#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Execute compact admission, full/zero-budget rejection and stale rollback."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[4]
source = (root / 'target/i386/latx/sys-tiered.c').read_text()
# The safe point precedes lookup, including after a guest fault/longjmp. No
# translated TB/call-entry pointer may cross its temporary RCU unlock.
loop = (root / 'accel/tcg/cpu-exec.c').read_text()
loop = loop[loop.index('cpu_exec_loop(CPUState *cpu,'):]
interrupt = loop.index('while (!cpu_handle_interrupt(cpu, &last_tb))')
pending = loop.index('if (unlikely(latxs_tier_pending()))', interrupt)
clear = loop.index('last_tb = NULL;', pending)
run = loop.index('latxs_tier_run_pending(cpu);', clear)
lookup = loop.index('tb = cpu_tb_lookup(', run)
assert interrupt < pending < clear < run < lookup
assert loop.index('const void *call_entry = NULL;', run) < lookup

def function(signature):
    start = source.index(signature)
    return source[start:source.index('\n}', start) + 2]

start = source.index('typedef struct HotAdmission {')
end = source.index('typedef struct TierStats {')
queue = source[start:end]
header = (root / 'target/i386/latx/include/latx-tiered.h').read_text()
start = header.index('typedef struct LatxsHotMember {')
member = header[start:header.index('} LatxsHotMember;', start) + len('} LatxsHotMember;')]
harness = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "latx-hotness.h"
#define HOT_ADMISSIONS 32
#define HOT_FAST_BATCH_MAX 8
#define MIN(a,b) ((a)<(b)?(a):(b))
#define HOT_RECIPE_TTL_NS (LATX_HOT_WINDOW_NS / 4)
static size_t allocated;
static void *g_malloc(size_t bytes)
{ allocated=bytes; void *p=malloc(bytes); assert(p); memset(p,0xa5,bytes); return p; }
#define g_free free
#define g_assert assert
""" + member + queue + r"""
_Static_assert(sizeof(HotBatchCandidate) % _Alignof(LatxHotBlock) == 0,
               "Member payload must be naturally aligned");
typedef uint64_t vaddr;
typedef struct TranslationBlock TranslationBlock;
typedef struct { const void *native; } TestPages;
typedef struct { TranslationBlock *next_tb[2]; int last_ir1_type; } Side;
#define IR1_TYPE_SPLITED 9
#define IS_AOT_TB 1u
#define IS_TU_TB 2u
struct TranslationBlock {
    uint64_t pc, page0, page1, next_pc[2];
    bool quicktrans, tier_hot, tier_aot_cold, private_member;
    unsigned cflags, size, bool_flags;
    Side *s_data;
    TestPages *pages;
    uintptr_t owner;
};
typedef struct { uint32_t hflags; } CPUX86State;
typedef struct { bool exclusive, running; CPUX86State *env_ptr; } CPUState;
typedef union { void *host_ptr; } run_on_cpu_data;
#define RCU_READ_LOCK_GUARD() ((void)0)
#define qemu_mutex_lock(p) ((void)(p))
#define qemu_mutex_unlock(p) ((void)(p))
#define qatomic_read(p) (*(p))
#define qatomic_set(p,v) (*(p)=(v))
#define qatomic_inc(p) (++*(p))
#define qatomic_dec(p) (--*(p))
#define CF_INVALID 1u
#define CF_NO_ACTIVE 2u
static int tier_lock, work_pending;
static HotBatch *pending_work, *staged_head, *staged_tail;
static unsigned staged_count;
static uint64_t staged_until, coord_epoch, coord_ns;
static uint32_t fast_batch_ns, fast_batch_wait_ns, coord_budget_ns;
static uint64_t peer_wait_ns, last_direct_admit_ns;
static unsigned admission_count;
static bool option_tiered, option_aot_hot;
static uint32_t compile_budget;
static HotAdmission admissions[HOT_ADMISSIONS];
static LatxHotBudget compile_account;
static struct { unsigned queue_full, expired, budget_stalls, stale, admitted;
    uint64_t admission_wait_ns, admission_ns, admission_rendezvous_ns;
    unsigned admission_batches, admission_queued_batches, admission_candidates;
    unsigned admission_merged, admission_duplicates, admission_coord_stalls;
    } tier_stats;
static uint64_t now_ns, generation;
static unsigned resolved, invalidated;
static bool bql_locked, flush_on_unlock, self_cpu=true;
static CPUState *cpu_list[2], *requested_cpu;
static unsigned requested_exits;
#define CPU_FOREACH(cpu) for(unsigned k=0; k<2 && ((cpu)=cpu_list[k]); k++)
#define HF_CPL_MASK 3
static void lats_request_tb_exit(CPUState *cpu)
{ requested_cpu=cpu; requested_exits++; }
static unsigned phase;
static CPUState *active_cpu;
#define current_cpu active_cpu
static void (*queued_fn)(CPUState *, run_on_cpu_data);
static run_on_cpu_data queued_data;
#define RUN_ON_CPU_HOST_PTR(p) ((run_on_cpu_data){.host_ptr=(p)})
#define qatomic_xchg(p,v) __atomic_exchange_n(p,v,__ATOMIC_ACQ_REL)
#define qatomic_load_acquire(p) (*(p))
#define qatomic_store_release(p,v) (*(p)=(v))
#define qatomic_cmpxchg(p,old,new) __sync_val_compare_and_swap(p,old,new)
static bool qemu_cpu_is_self(CPUState *cpu) { (void)cpu; return self_cpu; }
static bool qemu_mutex_iothread_locked(void) { return bql_locked; }
static void async_safe_run_on_cpu(CPUState *cpu,
    void (*fn)(CPUState *, run_on_cpu_data), run_on_cpu_data data)
{ (void)cpu; assert(!queued_fn); queued_fn=fn; queued_data=data; }
static void rcu_read_unlock(void)
{ assert(phase++==0); if(flush_on_unlock) generation++; }
static void cpu_exec_end(CPUState *cpu)
{ assert(phase++==1 && cpu->running); cpu->running=false; }
static void start_exclusive(void)
{ assert(phase++==2 && !active_cpu->running); active_cpu->exclusive=true; }
static void end_exclusive(void)
{ assert(phase++==3); active_cpu->exclusive=false; }
static void cpu_exec_start(CPUState *cpu)
{ assert(phase++==4 && !cpu->running); cpu->running=true; }
static void rcu_read_lock(void) { assert(phase++==5); }
static bool tb_is_tu(const TranslationBlock *t)
{ return t->bool_flags & IS_TU_TB; }
#define TB_TU_PAGES(tb) ((tb)->pages)
static uintptr_t tb_tu_identity(const TranslationBlock *t) { return t->owner; }
static bool latxs_tu_full_tier(const TranslationBlock *t)
{ return t->tier_hot || t->tier_aot_cold; }
static bool tb_is_lookup_private(const TranslationBlock *t)
{ return t->private_member; }
static bool tb_aot_profile;
static bool latxs_tier_aot_tb_enabled(void) { return tb_aot_profile; }
static unsigned tb_cflags(const TranslationBlock *t) { return t->cflags; }
""" + header[header.index('static inline bool latxs_tier_can_promote('):
             header.index('\nvoid latxs_tier_sample(')] + r"""
static bool resolve_stale;
static TranslationBlock tb, tb2;
static Side side;
static uint64_t tier_clock(void) { return now_ns; }
static bool cpu_in_exclusive_context(CPUState *cpu) { return cpu->exclusive; }
static uint64_t latxs_hot_generation(void) { return generation; }
static TranslationBlock *hot_live_tb(const LatxHotBlock *b)
{
    resolved++;
    TranslationBlock *t = b->pc == tb.pc ? &tb : b->pc == tb2.pc ? &tb2 : NULL;
    return !resolve_stale && t && latxs_tier_can_promote(t) ? t : NULL;
}
static bool hot_tb_match(const TranslationBlock *t, const LatxHotBlock *b)
{ return t->pc == b->pc && (uintptr_t)t == b->key.token; }
static bool latx_hot_code_mapping(uint64_t pc, unsigned bytes, uint64_t phys,
    uint64_t second, uint64_t live_phys, uint64_t live_second)
{ (void)pc; (void)bytes; return phys==live_phys && second==live_second; }
static uint64_t latx_hot_code_hash(const void *a, const void *b,
    uint64_t pc, unsigned bytes)
{ (void)a; (void)b; return pc ^ bytes; }
static void *qemu_ram_addr_to_host(uint64_t phys) { return (void *)(uintptr_t)phys; }
static void qemu_thread_jit_write(void) { }
static void qemu_thread_jit_execute(void) { }
static uint64_t tb_page_addr0(const TranslationBlock *t) { return t->page0; }
static uint64_t tb_page_addr1(const TranslationBlock *t) { return t->page1; }
static void tb_phys_invalidate_for_promotion(TranslationBlock *t)
{ assert(current_cpu->exclusive); invalidated++; t->cflags|=CF_INVALID; }
""" + (
    function('static void tier_cancel(')
    + function('static TranslationBlock *hot_live_local_tb(')
    + function('static void tier_admit_batch(')
    + function('static void tier_admit_work(')
    + function('static bool tier_budget_ready(')
    + function('bool latxs_tier_ready(')
    + function('bool latxs_tier_pending(')
    + function('void latxs_tier_run_pending(')
    + function('static void tier_publish_work(')
    + function('static void tier_request_dispatch(')
    + function('void latxs_tier_drain_fast(')
    + function('static bool tier_fast_duplicate(')
    + function('static void tier_submit(')
    + function('void latxs_tier_select_one(')
) + r"""
static LatxHotCandidate candidates[LATX_HOT_SELECTED];
static void reset(void)
{
    memset(admissions,0,sizeof(admissions));
    memset(&tier_stats,0,sizeof(tier_stats));
    compile_account=(LatxHotBudget){0};
    now_ns=LATX_HOT_WINDOW_NS+1; generation=2;
    option_tiered=true; compile_budget=1000; admission_count=0;
    resolved=invalidated=0; resolve_stale=false; work_pending=1;
    assert(!staged_head);
    pending_work=NULL; phase=0; bql_locked=false;
    staged_tail=NULL; staged_until=staged_count=0;
    fast_batch_ns=fast_batch_wait_ns=coord_budget_ns=0; coord_epoch=coord_ns=0;
    peer_wait_ns=last_direct_admit_ns=0;
    tb2=(TranslationBlock){0};
    cpu_list[0]=cpu_list[1]=NULL; requested_cpu=NULL; requested_exits=0;
    flush_on_unlock=false; queued_fn=NULL; self_cpu=true;
    side=(Side){0};
    tb=(TranslationBlock){ .pc=0x401000, .page0=0x2000, .page1=UINT64_MAX,
        .quicktrans=true, .s_data=&side, .size=10, .next_pc={0x402000,0x403000} };
    candidates[0]=(LatxHotCandidate){ .count=1, .compile_ns=100 };
    candidates[0].seed.key=(LatxHotKey){.generation=generation,.token=1};
    candidates[0].blocks[0]=(LatxHotBlock){
        .key=candidates[0].seed.key, .pc=tb.pc, .phys_pc=tb.page0,
        .phys_page1=tb.page1, .bytes=10, .instructions=3, .executions=1024 };
}
static void admit(void)
{
    CPUState cpu={ .exclusive=true };
    CPUState *previous_cpu=active_cpu;
    HotBatch *batch=tier_copy_batch(candidates,1);
    batch->requested_ns=now_ns-10;
    active_cpu=&cpu;
    tier_admit_work(&cpu,(run_on_cpu_data){.host_ptr=batch});
    active_cpu=previous_cpu;
    assert(!work_pending);
}
int main(void)
{
    /* Budget readiness never mutates reservations. Exhaustion suppresses
     * planning, cancellation restores room, and a new window reopens it. */
    reset(); work_pending=0;
    assert(!latxs_tier_ready(now_ns,0));
    assert(latxs_tier_ready(now_ns,100));
    compile_account=(LatxHotBudget){.epoch=1,.spent_ns=100};
    assert(!latxs_tier_ready(now_ns,100));
    compile_account.spent_ns=UINT64_MAX;
    assert(!latxs_tier_ready(now_ns,100));
    assert(latxs_tier_ready(2ULL*LATX_HOT_WINDOW_NS,100));
    assert(compile_account.epoch==1 && compile_account.spent_ns==UINT64_MAX);
    compile_account.spent_ns=100;
    latx_hot_budget_cancel(&compile_account,1,20);
    assert(latxs_tier_ready(now_ns,100));
    admission_count=HOT_ADMISSIONS;
    assert(!latxs_tier_ready(now_ns,100));
    admission_count=0; work_pending=1;
    assert(!latxs_tier_ready(now_ns,100));

    /* Pack all 32 candidates, including maximum and empty member prefixes.
     * Poisoning unused arrays verifies each published block comes from its
     * own valid prefix. Only the compact byte bound may be allocated. */
    unsigned total=0;
    memset(candidates,0x7b,sizeof(candidates));
    for (unsigned i=0;i<LATX_HOT_SELECTED;i++) {
        candidates[i].count=i==0?LATX_HOT_MEMBERS:i;
        candidates[i].compile_ns=100+i;
        candidates[i].seed.pc=0x1000+i;
        for(unsigned j=0;j<candidates[i].count;j++)
            candidates[i].blocks[j]=(LatxHotBlock){ .pc=i*1000+j,
                .key={ .token=i*1000+j+1 }, .instructions=5 };
        total+=candidates[i].count;
    }
    HotBatch *batch=tier_copy_batch(candidates,LATX_HOT_SELECTED);
    assert(allocated==sizeof(*batch)+LATX_HOT_SELECTED*sizeof(batch->selected[0])+
                      total*sizeof(LatxHotBlock));
    assert(allocated<sizeof(candidates)/4);
    unsigned first=0;
    for(unsigned i=0;i<batch->count;i++) {
        HotBatchCandidate *c=&batch->selected[i];
        assert(c->first==first && c->count==candidates[i].count);
        assert(c->seed.pc==candidates[i].seed.pc && c->compile_ns==100+i);
        assert(!memcmp(tier_batch_blocks(batch)+first,candidates[i].blocks,
                       c->count*sizeof(LatxHotBlock)));
        first+=c->count;
    }
    free(batch);
    reset(); compile_budget=0; admit();
    assert(tier_stats.budget_stalls==1 && !resolved && !invalidated);
    assert(!admission_count && !compile_account.spent_ns);
    reset();
    for(unsigned i=0;i<HOT_ADMISSIONS;i++)
        admissions[i]=(HotAdmission){ .count=1, .selected_ns=now_ns };
    admission_count=HOT_ADMISSIONS; admit();
    assert(tier_stats.queue_full==1 && !resolved && !invalidated);
    assert(!compile_account.spent_ns && admission_count==HOT_ADMISSIONS);
    reset(); resolve_stale=true; admit();
    assert(tier_stats.stale==1 && resolved==1 && !invalidated);
    assert(!compile_account.spent_ns && !admission_count);
    reset(); candidates[0].seed.key.generation--; admit();
    assert(tier_stats.stale==1 && !resolved && !invalidated);
    assert(!compile_account.spent_ns);
    reset(); admit();
    assert(resolved==1 && invalidated==1 && admission_count==1);
    assert(tier_stats.admitted==1 && compile_account.spent_ns==100);
    assert(admissions[0].quicktrans_members==1 && admissions[0].count==1);
    assert(admissions[0].members[0].executions==1024);
    assert(admissions[0].members[0].next_pc[1]==tb.next_pc[1]);
    reset(); candidates[0].blocks[0].call=true; admit();
    assert(admissions[0].members[0].next_pc[1]==tb.pc+tb.size);
    reset();
    admissions[0]=(HotAdmission){ .count=1, .selected_ns=0, .estimate_ns=100,
        .budget_epoch=1 };
    compile_account=(LatxHotBudget){ .epoch=1, .spent_ns=100 };
    admission_count=1; admit();
    assert(tier_stats.expired==1 && tier_stats.admitted==1);
    assert(admission_count==1 && compile_account.spent_ns==100);
    /* Ordinary AOT TBs can only replace active canonical entries in the
     * read-only TB profile. The existing promotion removes them before
     * publishing the recipe, preserving the source for accounting. */
    reset(); tb.bool_flags=IS_AOT_TB; tb.quicktrans=false;
    assert(!latxs_tier_can_promote(&tb));
    tb_aot_profile=true;
    assert(latxs_tier_can_promote(&tb));
    tb.cflags=CF_NO_ACTIVE; assert(!latxs_tier_can_promote(&tb));
    tb.cflags=CF_INVALID; assert(!latxs_tier_can_promote(&tb));
    tb.cflags=0; tb.private_member=true; assert(!latxs_tier_can_promote(&tb));
    tb.private_member=false; admit();
    assert(admission_count==1 && invalidated==1);
    assert(admissions[0].aot_hot_members==1 && !admissions[0].quicktrans_members);
    tb_aot_profile=false;
    /* A warm TU cache entry is eligible only if marked supplemental or hot.
     * Only resolved owner members can form a promotion. Native LLVM local
     * entries require their existing native owner and cannot be promoted. */
    reset(); tb.bool_flags=IS_AOT_TB|IS_TU_TB;
    tb.tier_aot_cold=true; assert(latxs_tier_can_promote(&tb));
    tb.tier_aot_cold=false; assert(!latxs_tier_can_promote(&tb));
    tb.tier_hot=true; assert(latxs_tier_can_promote(&tb));
    tb.private_member=true; assert(latxs_tier_can_promote(&tb));
    TestPages native_pages = { .native = &side };
    tb.pages=&native_pages; assert(!latxs_tier_can_promote(&tb));
    tb.pages=NULL;
    tb.private_member=false; tb.quicktrans=false;
    candidates[0].blocks[0].optimized=true;
    TranslationBlock sibling={0}; side.next_tb[0]=&sibling; admit();
    assert(tier_stats.stale==1 && !invalidated && !admission_count);
    assert(!compile_account.spent_ns);
    /* A proposal that includes an unregistered sibling cannot resolve it. */
    candidates[0].count=2;
    candidates[0].blocks[1]=(LatxHotBlock){ .pc=0x405000,
        .key={ .token=(uintptr_t)&sibling }, .optimized=true };
    admit();
    assert(tier_stats.stale==2 && !invalidated && !admission_count);
    assert(!compile_account.spent_ns);
    /* The recipe must name the exact live successor of the old split.
     * The order in which the sampler found the members is arbitrary. */
    for (unsigned same_owner = 0; same_owner <= 1; same_owner++) {
        reset();
        Side next_side = { .next_tb = { &tb, NULL } };
        tb.bool_flags = IS_TU_TB;
        tb.tier_hot = true;
        tb.owner = 1;
        tb2 = tb;
        tb2.owner = same_owner ? tb.owner : 2;
        tb2.pc += tb.size;
        tb2.s_data = &next_side;
        side.next_tb[1] = &tb2;
        side.last_ir1_type = IR1_TYPE_SPLITED;
        candidates[0].count = 2;
        candidates[0].blocks[1] = candidates[0].blocks[0];
        candidates[0].blocks[0].pc = tb2.pc;
        candidates[0].blocks[0].key.token = (uintptr_t)&tb2;
        candidates[0].blocks[1].key.token = (uintptr_t)&tb;
        candidates[0].blocks[0].optimized = true;
        candidates[0].blocks[1].optimized = true;
        admit();
        assert(admission_count == 1 && invalidated == 2);
        assert(admissions[0].members[0].split_next == 0);
        assert(admissions[0].members[1].split_next == same_owner);
    }
    reset(); option_tiered=false; compile_budget=0; admit();
    assert(tb.tier_hot && !invalidated && !admission_count);
    assert(!compile_account.spent_ns);
    /* The CPU loop publishes copied work, releases RCU/running state,
     * admits exclusively, then restores both states before normal dispatch. */
    reset(); work_pending=0;
    CPUState cpu={ .running=true }; active_cpu=&cpu;
    assert(!latxs_tier_pending());
    latxs_tier_select_one(&cpu,candidates,compile_budget);
    assert(latxs_tier_pending() && !queued_fn && work_pending);
    HotBatch *pending=pending_work;
    latxs_tier_select_one(&cpu,candidates,compile_budget);
    assert(pending_work==pending); /* Only one exclusive batch in flight. */
    latxs_tier_run_pending(&cpu);
    assert(phase==6 && cpu.running && !cpu.exclusive);
    assert(!pending_work && !work_pending && !queued_fn);
    assert(invalidated==1 && admission_count==1);
    latxs_tier_run_pending(&cpu); /* A batch cannot be consumed twice. */
    assert(phase==6 && admission_count==1);
    /* A flush while outside RCU must reject the old copied identity. */
    reset(); work_pending=0; cpu=(CPUState){.running=true};
    latxs_tier_select_one(&cpu,candidates,compile_budget);
    flush_on_unlock=true;
    latxs_tier_run_pending(&cpu);
    assert(phase==6 && cpu.running && tier_stats.stale==1 && !invalidated);
    assert(!compile_account.spent_ns && !admission_count);
    /* The next vCPU reaching the safe point can claim the copied snapshots. */
    reset(); work_pending=0;
    CPUState other={.running=true};
    latxs_tier_select_one(&other,candidates,compile_budget);
    latxs_tier_run_pending(&cpu);
    assert(phase==6 && !pending_work && !work_pending && admission_count==1);
    /* A BQL-held invocation retains the existing queued exclusive path. */
    reset(); work_pending=0;
    latxs_tier_select_one(&cpu,candidates,compile_budget);
    bql_locked=true;
    latxs_tier_run_pending(&cpu);
    assert(phase==0 && queued_fn && work_pending && !pending_work);
    cpu.exclusive=true; queued_fn(&cpu,queued_data);
    assert(!work_pending && admission_count==1);
    /* Timer submission requests only a translation-chain return from a live
     * CPL3 CPU, even when its own timer belongs to an idle/kernel CPU. */
    reset(); work_pending=0; self_cpu=false;
    CPUX86State kernel={0}, user={HF_CPL_MASK};
    cpu=(CPUState){ .running=true, .env_ptr=&kernel };
    other=(CPUState){ .running=true, .env_ptr=&user };
    cpu_list[0]=&cpu; cpu_list[1]=&other;
    latxs_tier_select_one(&cpu,candidates,compile_budget);
    assert(requested_exits==1 && requested_cpu==&other);
    assert(phase==0 && !queued_fn && pending_work);
    latxs_tier_run_pending(&cpu);
    assert(phase==6 && !work_pending && admission_count==1);
    /* Cheap rendezvous preserves immediate admission. A recent expensive
     * measurement switches to collection without changing eligibility. */
    reset(); work_pending=0; fast_batch_ns=8000000; fast_batch_wait_ns=50000;
    cpu=(CPUState){.running=true};
    last_direct_admit_ns=now_ns-10000; peer_wait_ns=2000;
    latxs_tier_select_one(&cpu,candidates,compile_budget);
    assert(latxs_tier_pending());
    latxs_tier_run_pending(&cpu);
    assert(invalidated==1 && !staged_head);
    /* Two independent hot counters share one rendezvous. A repeated loop
     * notification must neither extend the deadline nor fill another slot. */
    reset(); work_pending=0; fast_batch_ns=8000000; fast_batch_wait_ns=50000;
    last_direct_admit_ns=now_ns-10000; peer_wait_ns=120000;
    cpu=(CPUState){.running=true};
    CPUX86State user_env={HF_CPL_MASK}; cpu.env_ptr=&user_env;
    cpu_list[0]=&cpu;
    tb2=tb; tb2.pc+=0x20; tb2.page0+=0x20;
    candidates[1]=candidates[0]; candidates[1].seed.key.token=2;
    candidates[1].blocks[0].key.token=2;
    candidates[1].blocks[0].pc=tb2.pc;
    candidates[1].blocks[0].phys_pc=tb2.page0;
    latxs_tier_select_one(&cpu,candidates,compile_budget);
    uint64_t deadline=staged_until;
    now_ns+=1000;
    latxs_tier_select_one(&cpu,candidates+1,compile_budget);
    latxs_tier_select_one(&cpu,candidates,compile_budget);
    assert(staged_count==2 && staged_until==deadline && !latxs_tier_pending());
    latxs_tier_drain_fast(&cpu,deadline-1);
    assert(!requested_exits && !latxs_tier_pending());
    now_ns=deadline;
    latxs_tier_drain_fast(&cpu,now_ns);
    assert(requested_exits==1 && latxs_tier_pending());
    latxs_tier_run_pending(&cpu);
    assert(phase==6 && invalidated==2 && admission_count==2);
    assert(tier_stats.admission_batches==1 && tier_stats.admission_candidates==2 &&
           tier_stats.admission_merged==1 && tier_stats.admission_duplicates==1);
    assert(!staged_count && !staged_until && !pending_work);
    /* Coordination exhaustion is independent of compilation reservations. */
    coord_budget_ns=10; coord_epoch=now_ns/LATX_HOT_WINDOW_NS; coord_ns=10;
    assert(!latxs_tier_ready(now_ns,compile_budget));
    assert(latxs_tier_ready(now_ns+LATX_HOT_WINDOW_NS,compile_budget));
    assert(compile_account.spent_ns==200 && tier_stats.admission_coord_stalls==1);
    puts("PASS compact admission: coalescing, duplicate/deadline, budgets, stale rollback, owner closure, safe point and AOT marking");
}
"""
with tempfile.TemporaryDirectory(prefix='tier-admission-') as tmp:
    c, exe = Path(tmp) / 'test.c', Path(tmp) / 'test'
    c.write_text(harness)
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) +
                   ['-std=gnu11', '-O2', '-Wall', '-Werror', '-I',
                    str(root / 'target/i386/latx/include'), str(c),
                    str(root / 'target/i386/latx/hotness.c'), '-o', str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
