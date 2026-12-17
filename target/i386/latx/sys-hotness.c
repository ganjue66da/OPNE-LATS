/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "cpu.h"
#include "exec/exec-all.h"
#include "exec/cputlb.h"
#include "exec/replay-core.h"
#include "qemu/atomic.h"
#include "qemu/cutils.h"
#include "qemu/lockable.h"
#include "qemu/thread.h"
#include "qemu/timer.h"
#include "sysemu/cpu-timers.h"
#include "sysemu/tcg.h"
#include "latx-hotness.h"
#include "ir1.h"
#include "latx-hotness-sys.h"
#include "qemu/cacheflush.h"
#include "latx-misc.h"
#include "latx-options.h"
#include "latx-tiered.h"
#include "latx-config.h"
#include "latx-sigrt-sys.h"
#include "qemu/error-report.h"
#include "tcg/tcg.h"
#include "accel/tcg/tb-context.h"
#include "accel/tcg/tb-hash.h"

#define HOT_RUNNING 1ULL
#define HOT_REQUESTED 2ULL
#define HOT_SEQ_STEP 4ULL
#define HOT_STATE_MASK (HOT_RUNNING | HOT_REQUESTED)
#define HOT_COMPUTE_SHIFT 8
#define HOT_COMPUTE_SLOTS (1u << HOT_COMPUTE_SHIFT)
#define HOT_COMPUTE_DEFAULT_SAMPLES 1
#define HOT_COMPUTE_IDLE_NS 1000000000u
#define HOT_AOT_LOOKUP_WINDOW_NS 100000000u
#define HOT_AOT_LOOKUP_BUDGET_NS 1000000u

typedef enum HotAOTStage {
    HOT_AOT_IDLE,
    HOT_AOT_LOOKUP,
    HOT_AOT_REBUILD,
} HotAOTStage;

struct LatxHotCPU {
    /* Low two bits are state. Upper bits identify a single JIT invocation. */
    uint64_t run;
    uint64_t generation; /* vCPU thread only */
    CPUState *cpu;
    QEMUTimer *timer;
    uint32_t jitter;     /* timer thread only */
    HotAOTStage aot_stage;
    uint64_t aot_window_start, aot_spent, aot_started; /* vCPU thread only */
    LatxsHotAOTStats aot_stats; /* single writer; sampled by the reporter */
};

typedef struct HotStats {
    uint64_t requests, captured, chained, boundary, filtered, dropped;
    uint64_t invalidated_records, flushes, sample_ns, select_ns, counter_hits;
} HotStats;

typedef struct HotCompute {
    /* Writers hold the profiler lock; only the published key and time are
     * read on the miss path. CR3 zero is encoded as one. */
    uint64_t key, last, ready;
    unsigned samples;
} HotCompute;

typedef struct HotProfiler {
    QemuMutex lock;
    LatxHotTable table;
    uint64_t generation; /* atomic mirror for lockless execution entry */
    HotStats stats;
    LatxHotPolicy policy;
    /* Periodic selection runs on the main loop under the BQL. */
    LatxHotScratch scratch;
    LatxHotResult result;
    int64_t start_ns, last_select_ns, last_graph_ns, last_report_ns;
    int64_t last_fast_ns;
    uint32_t select_interval_ns;
    uint32_t aot_lookup_budget_ns, compute_samples;
    HotCompute compute[HOT_COMPUTE_SLOTS];
    GList *aot_lookup_cpus; /* lock protects list and retired stats */
    LatxsHotAOTStats aot_retired;
    uint64_t reported_requests, reported_counters; /* BQL only */
} HotProfiler;

/* Published once during CPU realization; invalidate/flush may run anywhere. */
static HotProfiler *profiler;
static bool fork_child;
static bool counter_enabled;
static bool counter_fast_select;
bool latxs_hot_exact_timing;
static bool trace_samples;
static bool trace_candidates;
static uint32_t counter_quantum = LATX_HOT_COUNTER_QUANTUM;

uint32_t latxs_hot_counter_quantum(void)
{
    return counter_quantum;
}

bool latxs_hot_counter_enabled(void)
{
    return counter_enabled && !fork_child;
}

#ifdef CONFIG_POSIX
static void hot_after_fork(void)
{
    CPUState *cpu;

    /* Only the calling thread remains. Never touch an inherited mutex. */
    qatomic_set(&profiler, NULL);
    fork_child = true;
    latxs_tier_after_fork();
    CPU_FOREACH(cpu) {
        ((X86CPU *)cpu)->latx_hotness = NULL;
    }
}
#endif

static uint32_t hot_option(const char *name, uint32_t fallback, uint32_t max)
{
    const char *value = getenv(name);
    unsigned long n;

    if (!value) {
        return fallback;
    }
    if (!g_ascii_isdigit(*value) || qemu_strtoul(value, NULL, 10, &n) ||
        n > max) {
        fprintf(stderr, "[LATS-HOT] invalid %s, using %u\n", name, fallback);
        return fallback;
    }
    return n;
}

bool latxs_hot_aot_begin(CPUState *cpu)
{
    HotProfiler *p = qatomic_read(&profiler);
    struct LatxHotCPU *s = latxs_hot_state(cpu);
    uint64_t now;

    if (!p || !s) {
        return false;
    }
    assert(s->aot_stage == HOT_AOT_IDLE);
    now = get_clock();
    if (now < s->aot_window_start ||
        now - s->aot_window_start >= HOT_AOT_LOOKUP_WINDOW_NS) {
        s->aot_window_start = now;
        s->aot_spent = 0;
    }
    if (p->aot_lookup_budget_ns < HOT_AOT_LOOKUP_WINDOW_NS &&
        s->aot_spent >= p->aot_lookup_budget_ns) {
        qatomic_set(&s->aot_stats.skips, s->aot_stats.skips + 1);
        return false;
    }
    s->aot_stage = HOT_AOT_LOOKUP;
    s->aot_started = now;
    qatomic_set(&s->aot_stats.lookups, s->aot_stats.lookups + 1);
    return true;
}

static void hot_aot_charge(struct LatxHotCPU *s, bool rebuild, bool abort)
{
    if (!s || s->aot_stage == HOT_AOT_IDLE) {
        return;
    }
    uint64_t now = get_clock();
    uint64_t ns = now >= s->aot_started ? now - s->aot_started : 0;
    uint64_t *total = s->aot_stage == HOT_AOT_LOOKUP ?
                      &s->aot_stats.lookup_ns : &s->aot_stats.rebuild_ns;

    s->aot_spent += ns;
    qatomic_set(total, *total + ns);
    if (abort) {
        qatomic_set(&s->aot_stats.aborts, s->aot_stats.aborts + 1);
    }
    s->aot_started = now;
    s->aot_stage = rebuild ? HOT_AOT_REBUILD : HOT_AOT_IDLE;
}

void latxs_hot_aot_lookup_done(CPUState *cpu, bool loaded, bool rebuild)
{
    struct LatxHotCPU *s = latxs_hot_state(cpu);

    if (loaded) {
        qatomic_set(&s->aot_stats.hits, s->aot_stats.hits + 1);
    }
    hot_aot_charge(s, rebuild, false);
}

void latxs_hot_aot_rebuild_done(CPUState *cpu)
{
    hot_aot_charge(latxs_hot_state(cpu), false, false);
}

static void hot_aot_accumulate(LatxsHotAOTStats *out,
                               const LatxsHotAOTStats *in)
{
    out->lookups += qatomic_read(&in->lookups);
    out->hits += qatomic_read(&in->hits);
    out->skips += qatomic_read(&in->skips);
    out->lookup_ns += qatomic_read(&in->lookup_ns);
    out->rebuild_ns += qatomic_read(&in->rebuild_ns);
    out->aborts += qatomic_read(&in->aborts);
}

void latxs_hot_aot_stats(LatxsHotAOTStats *stats)
{
    HotProfiler *p = qatomic_load_acquire(&profiler);

    *stats = (LatxsHotAOTStats){0};
    if (!p || !aot_hot_tu_lookup_enabled()) {
        return;
    }
    QEMU_LOCK_GUARD(&p->lock);
    *stats = p->aot_retired;
    for (GList *l = p->aot_lookup_cpus; l; l = l->next) {
        struct LatxHotCPU *s = l->data;

        hot_aot_accumulate(stats, &s->aot_stats);
    }
}

static HotCompute *hot_compute_slot(HotProfiler *p, uint64_t cr3)
{
    uint64_t tag = cr3 >> 5; /* PAE can use a 32-byte aligned root. */

    tag ^= tag >> 17;
    tag *= UINT64_C(0x9e3779b97f4a7c15);
    return &p->compute[tag >> (64 - HOT_COMPUTE_SHIFT)];
}

static void hot_compute_sample(HotProfiler *p, uint64_t cr3, uint64_t now,
                               bool quicktrans)
{
    HotCompute *c = hot_compute_slot(p, cr3);
    uint64_t key = cr3 + 1;

    uint64_t last = qatomic_read(&c->last);
    if (now < last) {
        return;
    }
    if (c->key != key || now - last > HOT_COMPUTE_IDLE_NS) {
        qatomic_store_release(&c->ready, 0);
        c->key = key;
        c->samples = 0;
    }
    /* Static discovery compensates for coverage lost on the fast TB path.
     * Do not expand the native baseline merely because a process is busy. */
    if (!quicktrans && !c->samples) {
        return;
    }
    qatomic_set(&c->last, now);
    if (c->samples < p->compute_samples && ++c->samples == p->compute_samples) {
        qatomic_store_release(&c->ready, key);
    }
}

bool latxs_hot_static_tu(CPUState *cpu, uint32_t flags, uint32_t cflags)
{
    HotProfiler *p = qatomic_read(&profiler);
    CPUX86State *env = cpu->env_ptr;

    /* Only expand normal 64-bit user code. A missing block alone says
     * nothing about the expected lifetime of the guest computation. */
    if (!p || !p->compute_samples || !(flags & HF_CS64_MASK) ||
        (flags & HF_CPL_MASK) != HF_CPL_MASK ||
        (cflags & (CF_COUNT_MASK | CF_PCREL | CF_SINGLE_STEP | CF_USE_ICOUNT |
                   CF_LAST_IO | CF_NOIRQ | CF_MEMI_ONLY | CF_NO_GOTO_TB |
                   CF_NO_GOTO_PTR))) {
        return false;
    }
    uint64_t cr3 = env->cr[3];
    if (env->cr[4] & CR4_PCIDE_MASK) {
        cr3 &= ~0xfffULL;
    }
    HotCompute *c = hot_compute_slot(p, cr3);
    uint64_t key = cr3 + 1;
    if (qatomic_load_acquire(&c->ready) != key) {
        return false;
    }
    uint64_t last = qatomic_read(&c->last);
    uint64_t now = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    return now >= last && now - last <= HOT_COMPUTE_IDLE_NS &&
           qatomic_load_acquire(&c->ready) == key;
}

static uint64_t hot_epoch(HotProfiler *p, int64_t now)
{
    return now > p->start_ns ? (now - p->start_ns) / LATX_HOT_WINDOW_NS : 0;
}

static void hot_log_candidate(uint64_t epoch, const LatxHotCandidate *c)
{
    if (!trace_candidates) return;
    char members[LATX_HOT_MEMBERS * 19 + 1] = { 0 };
    size_t used = 0;

    for (unsigned i = 0; i < c->count; i++) {
        used += snprintf(members + used, sizeof(members) - used,
                         "%s0x%" PRIx64, i ? "," : "", c->member_pc[i]);
    }
    fprintf(stderr, "[LATS-HOT] epoch=%" PRIu64 " reason=%s gen=%" PRIu64
            " cr3=0x%" PRIx64 " pc=0x%" PRIx64 " phys=0x%" PRIx64
            " cs=0x%" PRIx64 " flags=0x%x cflags=0x%x insns=%u"
            " heat_ns=%" PRIu64 " executions=%" PRIu64 " est_save_ns=%" PRIu64
            " est_compile_ns=%u members=%s\n",
            epoch, latx_hot_reason_name(c->reason), c->seed.key.generation,
            c->seed.key.cr3, c->seed.pc, c->seed.phys_pc, c->seed.cs_base,
            c->seed.flags, c->seed.cflags, c->instructions, c->heat_ns,
            c->executions, c->saved_ns, c->compile_ns, members);
}

/* Optional bounded diagnostics: live unpromoted counter work, not CPU time.
 * Saturated and shared counters provide lower bounds, never exact coverage. */
typedef struct HotResidual {
    struct { uint64_t pc, phys, work; uint32_t executions, instructions; } top[16];
    uint64_t blocks[4], work[4];
} HotResidual;

static void hot_residual_visit(void *object, uint32_t hash, void *opaque)
{
    const TranslationBlock *tb = object;
    HotResidual *r = opaque;
    uint32_t remaining = qatomic_read(&tb->tier_exec_count);
    uint32_t executions = LATX_HOT_EXEC_LIMIT - MIN(LATX_HOT_EXEC_LIMIT, remaining);
    (void)hash;
    if (!tb->quicktrans || tb_is_tu(tb) ||
        (tb_cflags(tb) & (CF_INVALID | CF_NO_ACTIVE)) ||
        (tb->flags & HF_CPL_MASK) != HF_CPL_MASK) return;
    unsigned bin = !remaining ? 3 : executions >= LATX_HOT_EXEC_COUNT ? 2 :
                   executions >= LATX_HOT_SUPPORT_COUNT ? 1 : 0;
    uint64_t work = (uint64_t)executions * tb->icount;
    r->blocks[bin]++;
    r->work[bin] += work;
    for (unsigned i = 0; i < G_N_ELEMENTS(r->top); i++) {
        if (work <= r->top[i].work) continue;
        memmove(&r->top[i+1], &r->top[i],
                (G_N_ELEMENTS(r->top)-i-1)*sizeof(r->top[0]));
        r->top[i].pc = tb->pc;
        r->top[i].phys = tb_page_addr0(tb);
        r->top[i].work = work;
        r->top[i].executions = executions;
        r->top[i].instructions = tb->icount;
        break;
    }
}

static void hot_report_residual(void)
{
    if (!counter_enabled || !getenv("LATS_HOT_RESIDUAL")) return;
    HotResidual r = { 0 };
    RCU_READ_LOCK_GUARD();
    for (unsigned i = 0; i < (qemu_tcg_mtcc_enabled() ? MTCC_NR : 1); i++) {
        qht_iter(&tb_ctx.htable[i], hot_residual_visit, &r);
    }
    for (unsigned i = 0; i < G_N_ELEMENTS(r.blocks); i++) {
        fprintf(stderr, "[LATS-HOT-RESIDUAL] bin=%u blocks=%" PRIu64
                " guest_insns_lower_bound=%" PRIu64 "\n", i, r.blocks[i], r.work[i]);
    }
    for (unsigned i = 0; i < G_N_ELEMENTS(r.top) && r.top[i].work; i++) {
        fprintf(stderr, "[LATS-HOT-RESIDUAL] pc=0x%" PRIx64 " phys=0x%" PRIx64
                " executions=%u insns=%u guest_insns_lower_bound=%" PRIu64 "\n",
                r.top[i].pc, r.top[i].phys, r.top[i].executions,
                r.top[i].instructions, r.top[i].work);
    }
}

static void hot_report(CPUState *cpu, HotProfiler *p)
{
    LatxHotResult *result = &p->result;
    HotStats stats;
    uint64_t generation;

    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    if (now - p->last_select_ns < p->select_interval_ns) {
        return;
    }
    p->last_select_ns = now;
    qemu_mutex_lock(&p->lock);
    stats = p->stats;
    if (stats.requests == p->reported_requests &&
        stats.counter_hits == p->reported_counters) {
        qemu_mutex_unlock(&p->lock);
        return;
    }
    p->reported_requests = stats.requests;
    p->reported_counters = stats.counter_hits;
    generation = p->table.generation;
    /* Selection reacts within the decay window; old heat still halves once
     * per second. Compilation remains charged to its one-second budget. */
    uint64_t select_start = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    p->table.now_ns = MAX(p->table.now_ns, now);
    uint64_t epoch = hot_epoch(p, p->table.now_ns);
    if (!option_tiered || latxs_tier_ready(now, p->policy.budget_ns)) {
        latx_hot_select(&p->table, epoch, &p->policy, &p->scratch, result);
    } else {
        memset(result->reasons, 0, sizeof(result->reasons));
        result->spent_ns = 0;
        for (unsigned i = 0; i < LATX_HOT_REJECTED; i++) {
            result->rejected[i].count = 0;
        }
    }
    p->stats.select_ns += qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - select_start;
    stats.select_ns = p->stats.select_ns;
    qemu_mutex_unlock(&p->lock);

    if (now - p->last_report_ns >= LATX_HOT_WINDOW_NS) {
        p->last_report_ns = now;
        fprintf(stderr, "[LATS-HOT] epoch=%" PRIu64 " gen=%" PRIu64
                " requests=%" PRIu64 " captured=%" PRIu64 " chained=%" PRIu64
                " boundary=%" PRIu64 " filtered=%" PRIu64 " dropped=%" PRIu64
                " invalidated_records=%" PRIu64 " flushes=%" PRIu64
                " sample_ns=%" PRIu64 " select_ns=%" PRIu64
                " counter_hits=%" PRIu64
                " selected=%u cold=%u ineligible=%u unprofitable=%u overlap=%u"
                " current=%u"
                " budget=%u limit=%u est_spent_ns=%u budget_ns=%u\n",
                epoch, generation, stats.requests, stats.captured, stats.chained,
                stats.boundary, stats.filtered, stats.dropped,
                stats.invalidated_records, stats.flushes, stats.sample_ns,
                stats.select_ns, stats.counter_hits,
                result->reasons[LATX_HOT_SELECT], result->reasons[LATX_HOT_COLD],
                result->reasons[LATX_HOT_INELIGIBLE],
                result->reasons[LATX_HOT_UNPROFITABLE],
                result->reasons[LATX_HOT_OVERLAP], result->reasons[LATX_HOT_CURRENT],
                result->reasons[LATX_HOT_BUDGET],
                result->reasons[LATX_HOT_LIMIT], result->spent_ns,
                p->policy.budget_ns);
        latxs_tier_report();
        hot_report_residual();
    }
    latxs_tier_select(cpu, result, p->policy.budget_ns);
    for (unsigned i = 0; i < result->reasons[LATX_HOT_SELECT]; i++) {
        hot_log_candidate(epoch, &result->selected[i]);
    }
    for (unsigned i = 0; getenv("LATS_HOT_LOG_REJECTED") &&
         i < LATX_HOT_REJECTED && result->rejected[i].count;
         i++) {
        hot_log_candidate(epoch, &result->rejected[i]);
    }
}

/* Main-loop timer, under the BQL. No new signal handlers are required. */
static void hot_tick(void *opaque)
{
    struct LatxHotCPU *s = opaque;
    HotProfiler *p = qatomic_read(&profiler);
    uint64_t run = qatomic_read(&s->run);
    int64_t now = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);

    if (!p) {
        return;
    }
    /* Kernel execution is outside the observation policy. Read the live
     * CPL rather than the invocation's entry TB: fast IRET/SYSRET can enter
     * user code without returning to the dispatcher. This only suppresses
     * profiler requests; architectural IRQ checks are unchanged. */
    CPUX86State *env = s->cpu->env_ptr;
    if ((qatomic_read(&env->hflags) & HF_CPL_MASK) == HF_CPL_MASK &&
        (latxs_hot_exact_timing ? (run & HOT_STATE_MASK) == HOT_RUNNING :
                                  !(run & HOT_REQUESTED)) &&
        qatomic_cmpxchg(&s->run, run, run | HOT_REQUESTED) == run) {
        /*
         * The vCPU may return naturally just before the translation-chain exit request. The request
         * can credit that boundary, never a later JIT invocation.
         */
        lats_request_tb_exit(s->cpu);
        qemu_mutex_lock(&p->lock);
        p->stats.requests++;
        qemu_mutex_unlock(&p->lock);
    }
    hot_report(s->cpu, p);
    /* Reuse the sampling timer; the dispatcher only sees ready work. */
    latxs_tier_drain_fast(s->cpu, now);

    /* Jitter prevents phase locking to periodic guest activity. */
    s->jitter = s->jitter * 1664525u + 1013904223u;
    timer_mod_ns(s->timer, now + LATX_HOT_SAMPLE_NS * 4 / 5 +
                           (s->jitter >> 8) % (LATX_HOT_SAMPLE_NS * 2 / 5 + 1));
}

void latxs_hot_init(CPUState *cpu)
{
    const char *enable = getenv("LATS_HOTNESS");
    HotProfiler *p = qatomic_read(&profiler);
    struct LatxHotCPU *s;

    latxs_tier_init();
    if (fork_child || ((!enable || strcmp(enable, "1")) &&
                       !option_tiered && !option_aot_hot)) {
        return;
    }
    if (!tcg_enabled() || !qemu_tcg_mode_2_lat() || icount_enabled() ||
        replay_mode != REPLAY_MODE_NONE) {
        if (option_tiered || option_aot_hot) {
            error_report("tiered/aothot require native LAT "
                         "without icount/replay");
            exit(EXIT_FAILURE);
        }
        return;
    }
    /* Compare the same tiered runtime with and without the profiler.
     * Do not suppress hot AOT recording or an enabled promotion budget. */
    if (option_tiered && !option_aot_hot &&
        hot_option("LATS_HOT_DIAG_SKIP_PROFILE", 0, 1) &&
        !hot_option("LATS_HOT_BUDGET_NS", LATX_HOT_BUDGET_NS, UINT32_MAX)) {
        if (cpu->cpu_index == 0) {
            fprintf(stderr, "[LATS-HOT] diagnostic profiler disabled\n");
        }
        return;
    }
    if (!p) {
        p = g_new0(HotProfiler, 1);
        qemu_mutex_init(&p->lock);
#ifdef CONFIG_POSIX
        /* AOT snapshot workers inherit CPU objects but no profiler locks. */
        pthread_atfork(NULL, NULL, hot_after_fork);
#endif
        trace_samples = getenv("LATS_HOT_TRACE") != NULL;
        trace_candidates = hot_option("LATS_HOT_LOG", 0, 1);
        counter_quantum = hot_option("LATS_HOT_COUNTER_QUANTUM",
                                     LATX_HOT_COUNTER_QUANTUM, 4096);
        if (counter_quantum < 128 || (counter_quantum & (counter_quantum - 1))) {
            counter_quantum = LATX_HOT_COUNTER_QUANTUM;
        }
        counter_enabled = option_tiered && hot_option("LATS_HOT_COUNTER", 1, 1);
        latxs_hot_exact_timing = hot_option("LATS_HOT_EXACT_TIMING", 1, 1);
        counter_fast_select = hot_option("LATS_HOT_FAST_SELECT", 1, 1);
        p->policy = (LatxHotPolicy)LATX_HOT_POLICY_DEFAULT;
        p->policy.min_heat_ns = LATX_HOT_SAMPLE_NS *
            MAX(1u, hot_option("LATS_HOT_MIN_SAMPLES", 3, 100));
        p->policy.budget_ns = hot_option("LATS_HOT_BUDGET_NS",
                                        p->policy.budget_ns, UINT32_MAX);
        p->policy.compile_fixed_ns = hot_option("LATS_HOT_COMPILE_FIXED_NS",
                                                p->policy.compile_fixed_ns,
                                                UINT32_MAX);
        p->policy.compile_ns_per_insn =
            hot_option("LATS_HOT_COMPILE_INSN_NS",
                       p->policy.compile_ns_per_insn, UINT32_MAX);
        p->policy.gain_permille = hot_option("LATS_HOT_GAIN_PERMILLE",
                                            p->policy.gain_permille, 1000);
        p->select_interval_ns = hot_option("LATS_HOT_SELECT_NS",
                                            LATX_HOT_SELECT_NS, LATX_HOT_WINDOW_NS);
        if (p->select_interval_ns < LATX_HOT_SAMPLE_NS) {
            p->select_interval_ns = LATX_HOT_SAMPLE_NS;
        }
        /* A Quicktrans sample identifies an address space with sustained
         * execution. Keep the fast path for startup, but give later misses
         * in that address space normal TU discovery and native returns.
         * A zero promotion budget still requests TB-only execution. */
        p->compute_samples = option_tiered && p->policy.budget_ns ?
            hot_option("LATS_HOT_STATIC_SAMPLES",
                       option_rastoptp ? HOT_COMPUTE_DEFAULT_SAMPLES : 0,
                       512) : 0;
        p->start_ns = p->last_select_ns =
            qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
        if (aot_hot_tu_lookup_enabled()) {
            p->aot_lookup_budget_ns = hot_option("LATS_AOT_LOOKUP_BUDGET_NS",
                HOT_AOT_LOOKUP_BUDGET_NS, HOT_AOT_LOOKUP_WINDOW_NS);
            fprintf(stderr, "[LATS-AOT-LOOKUP] budget_ns=%u window_ns=%u\n",
                    p->aot_lookup_budget_ns, HOT_AOT_LOOKUP_WINDOW_NS);
        }
        qatomic_store_release(&profiler, p);
        fprintf(stderr, "[LATS-HOT] enabled sample_ns=%u window_ns=%u "
                "select_interval_ns=%u min_heat_ns=%u budget_ns=%u "
                "model_gain_permille=%u model_fixed_ns=%u "
                "model_insn_ns=%u\n", LATX_HOT_SAMPLE_NS, LATX_HOT_WINDOW_NS,
                p->select_interval_ns, p->policy.min_heat_ns,
                p->policy.budget_ns, p->policy.gain_permille,
                p->policy.compile_fixed_ns, p->policy.compile_ns_per_insn);
    }
    s = g_new0(struct LatxHotCPU, 1);
    s->cpu = cpu;
    s->jitter = (uint32_t)(uintptr_t)cpu;
    s->timer = timer_new_ns(QEMU_CLOCK_REALTIME, hot_tick, s);
    if (aot_hot_tu_lookup_enabled()) {
        QEMU_LOCK_GUARD(&p->lock);
        p->aot_lookup_cpus = g_list_prepend(p->aot_lookup_cpus, s);
    }
    ((X86CPU *)cpu)->latx_hotness = s;
    timer_mod_ns(s->timer, qemu_clock_get_ns(QEMU_CLOCK_REALTIME) +
                 LATX_HOT_SAMPLE_NS);
}

void latxs_hot_destroy(CPUState *cpu)
{
    struct LatxHotCPU *s = latxs_hot_state(cpu);

    if (s) {
        HotProfiler *p = qatomic_read(&profiler);

        if (p && aot_hot_tu_lookup_enabled()) {
            QEMU_LOCK_GUARD(&p->lock);
            hot_aot_accumulate(&p->aot_retired, &s->aot_stats);
            p->aot_lookup_cpus = g_list_remove(p->aot_lookup_cpus, s);
        }
        timer_free(s->timer);
        ((X86CPU *)cpu)->latx_hotness = NULL;
        g_free(s);
    }
}

void latxs_hot_enter(CPUState *cpu)
{
    struct LatxHotCPU *s = latxs_hot_state(cpu);
    HotProfiler *p = qatomic_read(&profiler);
    uint64_t seq = qatomic_read(&s->run);

    if (!latxs_hot_exact_timing) {
        return;
    }
    s->generation = qatomic_read(&p->generation);
    qatomic_store_release(&s->run, (seq + HOT_SEQ_STEP) | HOT_RUNNING);
}

bool latxs_hot_leave(CPUState *cpu)
{
    struct LatxHotCPU *s = latxs_hot_state(cpu);
    HotProfiler *p = qatomic_read(&profiler);
    uint64_t seq = qatomic_read(&s->run) & ~HOT_STATE_MASK;

    if (!latxs_hot_exact_timing && p) {
        s->generation = qatomic_read(&p->generation);
    }
    return qatomic_xchg(&s->run, seq) & HOT_REQUESTED;
}

void latxs_hot_abort(CPUState *cpu)
{
    HotProfiler *p = qatomic_read(&profiler);

    /* Translation may exit on a guest fault or a code-cache flush. Charge
     * the interrupted lookup or rebuild before starting another request. */
    hot_aot_charge(latxs_hot_state(cpu), false, true);
    if (latxs_hot_leave(cpu)) {
        WITH_QEMU_LOCK_GUARD(&p->lock) {
            p->stats.dropped++;
        }
    }
}

#ifdef CONFIG_LATX_TU
typedef struct HotReturnKey {
    const TranslationBlock *call;
    uint64_t pc, phys_pc;
} HotReturnKey;

static bool hot_return_match(const void *object, const void *key)
{
    const TranslationBlock *tb = object;
    const HotReturnKey *ret = key;
    const TranslationBlock *call = ret->call;

    return tb->pc == ret->pc && tb_page_addr0(tb) == ret->phys_pc &&
           tb->cs_base == call->cs_base && tb->flags == call->flags &&
           tb_cflags(tb) == tb_cflags(call);
}

/*
 * Sampling holds the profiler lock. Do not use a lookup that fills a TLB,
 * walks guest page tables or acquires the BQL here. Reuse only a physical
 * mapping already recorded on the source TB, then probe the live QHT.
 */
static TranslationBlock *hot_live_successor(const TranslationBlock *tb,
                                            uint64_t pc)
{
    HotReturnKey ret = { .call = tb, .pc = pc,
        .phys_pc = (tb_page_addr0(tb) & TARGET_PAGE_MASK) |
                   (pc & ~TARGET_PAGE_MASK) };
    unsigned mtcc = qemu_tcg_mtcc_enabled() ?
        (qatomic_read(&tb->misc_flags) & MF_MTCC_ID_MASK) >>
        MF_MTCC_ID_SHIFT : 0;

    if ((tb->pc ^ ret.pc) & TARGET_PAGE_MASK) {
        bool mapped = false;
        if (tb_page_addr1(tb) != (tb_page_addr_t)-1 &&
            (ret.pc & TARGET_PAGE_MASK) ==
                (tb->pc & TARGET_PAGE_MASK) + TARGET_PAGE_SIZE) {
            ret.phys_pc = tb_page_addr1(tb) | (pc & ~TARGET_PAGE_MASK);
            mapped = true;
        } else if (tb_is_tu(tb) && latxs_tu_full_tier(tb)) {
            const TranslationUnitPages *pages = TB_TU_PAGES(tb);
            /* Internal TU edges have no jmp_dest. Reuse its immutable page
             * descriptor to find a live cross-page successor without a TLB
             * fill or page walk under the profiler lock. Final admission and
             * compilation still revalidate every mapping and code byte. */
            for (unsigned i = 0; pages &&
                 i < TRANSLATION_UNIT_MAX_PAGES; i++) {
                uint64_t packed = pages->pages[i].vp_phys_hi;
                if (packed == UINT64_MAX) break;
                if (tu_page_desc_vp(packed) == (pc & TARGET_PAGE_MASK)) {
                    ret.phys_pc = tu_page_desc_phys(packed,
                        pages->pages[i].mix) | (pc & ~TARGET_PAGE_MASK);
                    mapped = true;
                    break;
                }
            }
        }
        if (!mapped) return NULL;
    }
    uint32_t hash = tb_hash_func(ret.phys_pc, ret.pc, tb->flags,
                                 tb->cs_base, tb_cflags(tb));
    TranslationBlock *next = qht_lookup_custom(&tb_ctx.htable[mtcc], &ret,
                                                hash, hot_return_match);
    if (tb_is_tu(tb) && latxs_tu_full_tier(tb) &&
        (!next || !tb_is_tu(next) ||
         tb_tu_identity(next) != tb_tu_identity(tb))) {
        TranslationBlock *local = latxs_tier_owner_member(tb, pc);

        if (local && tb_is_lookup_private(local) && hot_return_match(local, &ret)) {
            return local;
        }
    }
    return next;
}
#endif

static bool hot_snapshot(CPUX86State *env, const TranslationBlock *tb,
                          LatxHotKey key, LatxHotBlock *block)
{
    uint32_t cflags = tb_cflags(tb);

    if ((cflags & (CF_INVALID | CF_NO_ACTIVE)) ||
        (tb->flags & HF_CPL_MASK) != HF_CPL_MASK || (cflags & CF_PCREL) ||
        (tb->misc_flags & MF_END_SYSCALL)) {
        return false;
    }
    *block = (LatxHotBlock) {
        .key = key, .pc = tb->pc, .phys_pc = tb_page_addr0(tb),
        .phys_page1 = tb_page_addr1(tb),
        .cs_base = tb->cs_base, .flags = tb->flags, .cflags = cflags,
        .instructions = tb->icount, .bytes = tb->size,
        .executions = tb_is_tu(tb) && qatomic_read(&tb->tier_hot) ?
            qatomic_read(&tb->tier_exec_count) :
            counter_enabled && tb->quicktrans ?
                (LATX_HOT_EXEC_LIMIT - MIN(LATX_HOT_EXEC_LIMIT,
                    qatomic_read(&tb->tier_exec_count))) : 0,
        .optimized = tb_is_tu(tb) && latxs_tu_full_tier(tb),
        .eligible = latxs_tier_can_promote(tb) &&
            tb_page_addr0(tb) != (tb_page_addr_t)-1 &&
            (tb_page_addr1(tb) == (tb_page_addr_t)-1 ||
             (cp_tu_pages() && cp_tu_cptb())) &&
            !(tb->flags & HF_FORCE_TB_MODE) &&
            (!option_tiered ||
             (!tlb_rw_check(env, MMU_DATA_STORE, tb->pc) &&
              (tb_page_addr1(tb) == (tb_page_addr_t)-1 ||
               !tlb_rw_check(env, MMU_DATA_STORE,
                             (tb->pc & TARGET_PAGE_MASK) + TARGET_PAGE_SIZE)))) &&
            !(cflags & (CF_SINGLE_STEP | CF_USE_ICOUNT | CF_NOIRQ |
                         CF_LAST_IO | CF_MEMI_ONLY | CF_NO_GOTO_TB |
                         CF_NO_GOTO_PTR)),
    };
    block->key.token = (uintptr_t)tb;
    if (block->eligible) {
        for (unsigned i = 0; i < 2; i++) {
            uintptr_t link = qatomic_read(&tb->jmp_dest[i]);
            if (!(link & 1)) {
                block->links[i] = link;
            }
        }
#ifdef CONFIG_LATX_TU
        /* Only TU/Quicktrans producers publish a persistent last-op type.
         * Ordinary native CALLs can instead be recognized by their RAS site. */
        bool call = tb->s_data &&
            (((tb->quicktrans || tb_is_tu(tb)) &&
              tcg_tb_has_private_s_data(tb) &&
              (tb->s_data->last_ir1_type == IR1_TYPE_CALL ||
               tb->s_data->last_ir1_type == IR1_TYPE_CALLIN)) ||
             (!tb->quicktrans && !tb_is_tu(tb) && tb->inst_ptr_offset));
        block->call = call;
        block->returns = tb->s_data && (tb->quicktrans || tb_is_tu(tb)) &&
            tcg_tb_has_private_s_data(tb) &&
            tb->s_data->last_ir1_type == IR1_TYPE_RET;
        if (call) {
            /* Match native TU exploration: follow the caller continuation,
             * not its callee. Independent functions retain their own loops. */
            uintptr_t ret = 0;
            if (tb->inst_ptr_offset &&
                (qatomic_read(&tb->misc_flags) & MF_RAS_LINKED)) {
                uintptr_t link = qatomic_read(&tb->ras_dest);
                if (!(link & 1)) ret = link;
            }
            if (!ret) ret = (uintptr_t)hot_live_successor(tb,
                                                        tb->pc + tb->size);
            block->links[0] = ret;
            block->links[1] = 0;
        } else {
            /* A live decoded successor can exist before direct linking, or
             * after its incoming link was invalidated by an upgrade. Recover
             * that CFG edge without translating code or walking page tables. */
            for (unsigned i = 0; i < 2; i++) {
                if (!block->links[i] && tb->next_pc[i]) {
                    block->links[i] = (uintptr_t)hot_live_successor(
                        tb, tb->next_pc[i]);
                }
            }
        }
        if (block->optimized) {
            block->owner_local = tb_is_lookup_private(tb);
            block->owner = tb_tu_identity(tb);
            for (unsigned i = 0; i < 2; i++) {
                block->owner_links[i] = (uintptr_t)tb->s_data->next_tb[i];
            }
        }
#endif
    }
    return true;
}

/* Graph snapshots read the live Quicktrans counter just like an exit sample.
 * Credit that measured frequency, including blocks between notification
 * thresholds. Native TU execution fields are admission snapshots, not counters;
 * they and unexecuted graph metadata must not acquire new frequency credit. */
static void hot_graph_observe(HotProfiler *p, const TranslationBlock *tb,
                               const LatxHotBlock *block, uint64_t epoch)
{
    if (counter_enabled && tb->quicktrans &&
        block->executions >= LATX_HOT_SUPPORT_COUNT) {
        latx_hot_observe_counter(&p->table, block, epoch);
    } else {
        latx_hot_track(&p->table, block, epoch);
    }
}

/* Other vCPUs may execute either mask; both carry an unambiguous exit reason.
 * Saturated counters patch the TB entry, so serialize with entry poisoning.
 * Invalidation releases jmp_lock before entering the profiler. */
static void hot_counter_backoff(TranslationBlock *tb)
{
    if (!tb->quicktrans || tb->tier_counter_offset == TB_JMP_OFFSET_INVALID) {
        return;
    }
    uint32_t remaining = qatomic_read(&tb->tier_exec_count);
    if (!remaining) {
        /* Skip the entire inline counter after saturation. A peer already
         * in the prefix sees zero and branches to the same guest body. */
        uint32_t *entry = (uint32_t *)((uintptr_t)tb->tc.ptr +
                                       tb->tier_counter_start);
        unsigned words = (tb->tier_counter_offset + 8 -
                          tb->tier_counter_start) / 4;
        uint32_t branch = 0x50000000u | ((words & 0xffff) << 10) |
                          ((words >> 16) & 0x3ff); /* B guest body. */
        qemu_spin_lock(&tb->jmp_lock);
        if (!(tb_cflags(tb) & (CF_INVALID | CF_NO_ACTIVE)) &&
            qatomic_read(entry) != branch) {
            qatomic_set(entry, branch);
            flush_idcache_range((uintptr_t)entry, (uintptr_t)entry, 4);
        }
        qemu_spin_unlock(&tb->jmp_lock);
        return;
    }
    uint32_t executions = LATX_HOT_EXEC_LIMIT - MIN(LATX_HOT_EXEC_LIMIT, remaining);
    uint32_t mask = latx_hot_counter_mask(executions, counter_quantum);
    uint32_t *patch = (uint32_t *)((uintptr_t)tb->tc.ptr + tb->tier_counter_offset);
    uint32_t old = qatomic_read(patch);
    /* A peer can store an older remaining count after this CPU's exit.
     * Never shorten a notification interval that was already extended. */
    mask = MAX(mask, (old >> 10) & 0xfff);
    uint32_t updated = (old & ~(0xfffu << 10)) | (mask << 10);
    if (old != updated) {
        qatomic_set(patch, updated);
        flush_idcache_range((uintptr_t)patch, (uintptr_t)patch, 4);
    }
}

void latxs_hot_sample(CPUState *cpu, const TranslationBlock *entry,
                      const TranslationBlock *sample, int exit, bool timed)
{
    HotProfiler *p = qatomic_read(&profiler);
    struct LatxHotCPU *s = latxs_hot_state(cpu);
    CPUX86State *env = cpu->env_ptr;
    LatxHotBlock block;
    LatxHotKey key = { .cr3 = env->cr[3], .generation = s->generation };
    uint64_t sample_start = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    uint64_t epoch;

    QEMU_LOCK_GUARD(&p->lock);
    if (!sample || s->generation != p->table.generation ||
        (tb_cflags(sample) & (CF_INVALID | CF_NO_ACTIVE))) {
        p->stats.dropped++;
        return;
    }
    p->stats.captured++;
    bool counted = exit == LATX_HOT_COUNTER_EXIT;
    if (counted) hot_counter_backoff((TranslationBlock *)sample);
    p->stats.counter_hits += counted;
    p->stats.chained += sample != entry;
    p->stats.boundary += exit > TB_EXIT_IDX1;
    if (env->cr[4] & CR4_PCIDE_MASK) {
        key.cr3 &= ~0xfffULL;
    }
    if (!hot_snapshot(env, sample, key, &block)) {
        p->stats.filtered++;
        return;
    }
    /* An entry counter is evidence of concentrated execution and often
     * arrives before the address space's first periodic sample. */
    if ((timed || counted) && block.eligible && p->compute_samples &&
        (sample->flags & HF_CS64_MASK)) {
        hot_compute_sample(p, key.cr3, sample_start, sample->quicktrans);
    }
    latxs_tier_sample(sample, timed);
    if (timed && !sample->quicktrans && !tb_is_tu(sample) &&
        !(sample->bool_flags & IS_AOT_TB) && aot_hot_coverage_enabled()) {
        /* The save worker sees this copy in the fork snapshot. Sampling
         * already holds the profiler lock; no new counter in guest code. */
        TranslationBlock *tb = (TranslationBlock *)sample;
        uint32_t n = qatomic_read(&tb->tier_exec_count);

        if (n != UINT32_MAX) {
            qatomic_set(&tb->tier_exec_count, n + 1);
        }
    }
    p->table.now_ns = MAX(p->table.now_ns, sample_start);
    epoch = hot_epoch(p, p->table.now_ns);
    if (trace_samples && timed) {
        fprintf(stderr, "[LATS-HOT-SAMPLE] ns=%" PRIu64 " cr3=0x%" PRIx64
                " pc=0x%" PRIx64 " optimized=%u executions=%u insns=%u"
                " aot=%u supplemental=%u\n",
                sample_start, key.cr3, block.pc, block.optimized,
                block.executions, block.instructions,
                (sample->bool_flags & IS_AOT_TB) != 0, sample->tier_aot_cold);
    }
    if (counted || (timed && counter_enabled && sample->quicktrans)) {
        latx_hot_observe_counter(&p->table, &block, epoch);
    }
    if (timed) {
        latx_hot_observe(&p->table, &block, epoch);
    }
    bool fast = option_tiered && counter_fast_select && counted &&
        block.eligible && !block.optimized &&
        latxs_tier_ready(sample_start, p->policy.budget_ns) &&
        (latx_hot_start_fast(&p->table, block.key) ||
         sample_start - p->last_fast_ns >= 1000000);
    /* Admission readiness gates immediate planning, not periodic observation.
     * Pending work may coincide with a timed return from an old hot TU;
     * retain that graph so its newly executed successors can drive growth. */
    if (option_tiered && block.eligible &&
        (fast || sample_start - p->last_graph_ns >= 5000000)) {
        p->last_graph_ns = sample_start;
        const TranslationBlock *graph[LATX_HOT_GRAPH] = { sample };
        LatxHotGraphIndex graph_index = {0};
        latx_hot_graph_node(&graph_index, (uintptr_t)sample, 0);
        uintptr_t owners[LATX_HOT_GRAPH];
        unsigned count = 1, owner_count = 0;
        for (unsigned i = 0; i < count; i++) {
            LatxHotBlock from;
            if (!hot_snapshot(env, graph[i], key, &from) || !from.eligible ||
                from.flags != block.flags || from.cflags != block.cflags ||
                from.cs_base != block.cs_base) {
                continue;
            }
            hot_graph_observe(p, graph[i], &from, epoch);
            uintptr_t identity = from.optimized ? tb_tu_identity(graph[i]) : 0;
            bool owner_seen = !identity;
            for (unsigned n = 0; n < owner_count; n++) {
                owner_seen |= owners[n] == identity;
            }
            if (!owner_seen) {
                owners[owner_count++] = identity;
                /* A broad caller graph can exhaust the traversal bound before
                 * all members of an old owner are visited. Snapshot its small
                 * invalidation chain directly so closure need not split it. */
                for (unsigned direction = 0; direction < 2; direction++) {
                    const TranslationBlock *owner = graph[i];
                    for (unsigned n = 1; n < LATX_HOT_MEMBERS; n++) {
                        owner = owner->s_data->next_tb[direction];
                        if (!owner) break;
                        LatxHotBlock sibling;
                        if (!hot_snapshot(env, owner, key, &sibling) ||
                            !sibling.eligible || !sibling.optimized ||
                            sibling.flags != block.flags ||
                            sibling.cflags != block.cflags ||
                            sibling.cs_base != block.cs_base) break;
                        latx_hot_track(&p->table, &sibling, epoch);
                    }
                }
            }
            for (unsigned j = 0; j < 4 && count < LATX_HOT_GRAPH; j++) {
                uintptr_t token = j < 2 ? from.links[j] : from.owner_links[j - 2];
                unsigned k = latx_hot_graph_node(&graph_index, token, count);
                if (token && k == count) {
                    graph[count++] = (const TranslationBlock *)token;
                }
            }
        }
    }
    if (fast) {
        LatxHotCandidate candidate;
        p->last_fast_ns = sample_start;
        if (latx_hot_candidate(&p->table, block.key, epoch, &p->policy,
                               &candidate)) {
            hot_log_candidate(epoch, &candidate);
            latxs_tier_select_one(cpu, &candidate, p->policy.budget_ns);
        }
    }
    p->stats.sample_ns += qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - sample_start;
}

void latxs_hot_invalidate(const TranslationBlock *tb)
{
    HotProfiler *p = qatomic_load_acquire(&profiler);

    if (!fork_child) {
        latxs_tier_invalidate(tb);
    }
    /* Kernel TBs never enter the table. CF_INVALID was published already. */
    if (unlikely(p) && (tb->flags & HF_CPL_MASK) == HF_CPL_MASK) {
        WITH_QEMU_LOCK_GUARD(&p->lock) {
            p->stats.invalidated_records += latx_hot_forget(&p->table,
                                                           (uintptr_t)tb);
        }
    }
}

void latxs_hot_flush(void)
{
    HotProfiler *p = qatomic_load_acquire(&profiler);

    if (unlikely(p)) {
        WITH_QEMU_LOCK_GUARD(&p->lock) {
            latx_hot_reset(&p->table);
            for (unsigned i = 0; i < ARRAY_SIZE(p->compute); i++) {
                qatomic_store_release(&p->compute[i].ready, 0);
                p->compute[i].samples = 0;
            }
            qatomic_set(&p->generation, p->table.generation);
            p->stats.flushes++;
            latxs_tier_flush();
        }
    }
}

uint64_t latxs_hot_generation(void)
{
    HotProfiler *p = qatomic_load_acquire(&profiler);
    return p ? qatomic_read(&p->generation) : UINT64_MAX;
}
