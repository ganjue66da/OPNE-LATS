/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "cpu.h"
#include "exec/exec-all.h"
#include "qemu/atomic.h"
#include "qemu/cutils.h"
#include "qemu/main-loop.h"
#include "qemu/rcu.h"
#include "sysemu/cpus.h"
#include "qemu/timer.h"
#include "sysemu/tcg.h"
#include "tcg/tcg.h"
#include "accel/tcg/tb-context.h"
#include "accel/tcg/tb-hash.h"
#include "latx-hotness-sys.h"
#include "latx-options.h"
#include "latx-tiered.h"
#include "latx-sigrt-sys.h"
#include "ir1.h"

#define HOT_ADMISSIONS 32
#define HOT_RECIPE_TTL_NS (LATX_HOT_WINDOW_NS / 4)
#define HOT_FAST_BATCH_NS 8000000u
#define HOT_FAST_BATCH_MAX 8
#define HOT_FAST_BATCH_WAIT_NS 50000u
#define HOT_COORD_BUDGET_NS 75000000u

typedef struct HotAdmission {
    LatxHotBlock context;
    LatxsHotMember members[LATX_HOT_MEMBERS];
    unsigned count, quicktrans_members, aot_hot_members, owner_local_members;
    uint32_t estimate_ns;
    uint64_t selected_ns, budget_epoch;
} HotAdmission;

/* Admission only needs the context and live member snapshots. Keep ranking
 * data and unused policy capacity out of the exclusive-work queue. */
typedef struct HotBatchCandidate {
    LatxHotBlock seed;
    uint32_t compile_ns;
    unsigned count, first;
} HotBatchCandidate;

typedef struct HotBatch {
    struct HotBatch *next;
    unsigned count;
    uint64_t requested_ns, rendezvous_ns;
    bool queued;
    HotBatchCandidate selected[];
} HotBatch;

_Static_assert(sizeof(HotBatchCandidate) % _Alignof(LatxHotBlock) == 0,
               "Hot admission payload must retain member alignment");

static const LatxHotBlock *tier_batch_blocks(const HotBatch *batch)
{
    return (const LatxHotBlock *)(batch->selected + batch->count);
}

static HotBatch *tier_copy_batch(const LatxHotCandidate *candidates,
                                 unsigned count)
{
    size_t members = 0;
    for (unsigned i = 0; i < count; i++) members += candidates[i].count;
    HotBatch *copy = g_malloc(sizeof(*copy) + count * sizeof(copy->selected[0]) +
                             members * sizeof(LatxHotBlock));
    *copy = (HotBatch){ .count = count };
    LatxHotBlock *blocks = (LatxHotBlock *)(copy->selected + count);
    unsigned first = 0;
    for (unsigned i = 0; i < count; i++) {
        const LatxHotCandidate *c = &candidates[i];
        copy->selected[i] = (HotBatchCandidate) {
            .seed = c->seed, .compile_ns = c->compile_ns,
            .count = c->count, .first = first,
        };
        memcpy(blocks + first, c->blocks, c->count * sizeof(*blocks));
        first += c->count;
    }
    return copy;
}

typedef struct TierStats {
    uint64_t tb_compiles, tb_insns, tb_bytes, tb_ns;
    uint64_t tu_compiles, tu_members, tu_insns, tu_bytes, tu_ns;
    uint64_t static_tus, static_members;
    uint64_t admitted, stale, queue_full, expired, invalidated;
    uint64_t attempts, promoted, fallback, promotion_ns, budget_stalls;
    uint64_t tb_samples, tu_samples, aot_samples, promoted_samples;
    uint64_t aot_layout_compiles, aot_layout_samples, aot_hot_promotions;
    uint64_t tb_tu_bypass, tu_tb_bypass;
    uint64_t qt_compiles, qt_insns, qt_bytes, qt_ns, qt_samples;
    uint64_t qt_promoted_members, qt_tu_links, tu_qt_links;
    uint64_t qt_time_samples, tu_time_samples, tb_time_samples;
    uint64_t admission_wait_ns, admission_ns, admission_rendezvous_ns;
    uint64_t admission_batches, admission_queued_batches;
    uint64_t admission_candidates, admission_merged, admission_duplicates;
    uint64_t admission_coord_stalls;
    uint64_t aot_tb_promotions;
} TierStats;

/* Admissions own copied recipes, never dereferenceable old TB pointers. */
static QemuMutex tier_lock;
static HotAdmission admissions[HOT_ADMISSIONS];
static TierStats tier_stats;
static bool initialized, stats_enabled, trace_promotions;
static int work_pending;
static HotBatch *pending_work;
/* tier_lock protects collection; the timer reads the deadline as a hint. */
static HotBatch *staged_head, *staged_tail;
static unsigned staged_count;
static uint64_t staged_until;
static unsigned admission_count;
static LatxHotBudget compile_account;
static uint32_t compile_budget = LATX_HOT_BUDGET_NS;
static uint32_t fast_batch_ns, fast_batch_wait_ns, coord_budget_ns;
static uint64_t coord_epoch, coord_ns;
static uint64_t peer_wait_ns, last_direct_admit_ns;

static void tier_cancel(HotAdmission *a)
{
    latx_hot_budget_cancel(&compile_account, a->budget_epoch, a->estimate_ns);
    a->count = 0;
    qatomic_dec(&admission_count);
}

void latxs_tier_after_fork(void)
{
    /* AOT workers must never acquire inherited runtime locks. */
    stats_enabled = false;
    qatomic_set(&pending_work, NULL);
    qatomic_set(&staged_until, 0);
    staged_head = staged_tail = NULL;
    staged_count = 0;
}

static uint64_t tier_clock(void)
{
    return qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
}

uint64_t latxs_tier_now(void)
{
    return stats_enabled ? tier_clock() : 0;
}

void latxs_tier_report(void)
{
    TierStats s;
    LatxsHotAOTStats aot;

    if (!stats_enabled) {
        return;
    }
    qemu_mutex_lock(&tier_lock);
    s = tier_stats;
    qemu_mutex_unlock(&tier_lock);
    latxs_hot_aot_stats(&aot);
    fprintf(stderr, "[LATS-TIER] tb_compiles=%" PRIu64 " tb_insns=%" PRIu64
            " tb_bytes=%" PRIu64 " tb_ns=%" PRIu64
            " tu_compiles=%" PRIu64 " tu_members=%" PRIu64
            " tu_insns=%" PRIu64 " tu_bytes=%" PRIu64 " tu_ns=%" PRIu64
            " static_tus=%" PRIu64 " static_members=%" PRIu64
            " admitted=%" PRIu64 " stale=%" PRIu64 " queue_full=%" PRIu64
            " expired=%" PRIu64 " invalidated=%" PRIu64
            " attempts=%" PRIu64 " promoted=%" PRIu64 " fallback=%" PRIu64
            " promotion_ns=%" PRIu64 " budget_stalls=%" PRIu64
            " tb_samples=%" PRIu64 " tu_samples=%" PRIu64
            " aot_samples=%" PRIu64 " promoted_samples=%" PRIu64
            " aot_layout_compiles=%" PRIu64 " aot_layout_samples=%" PRIu64
            " aot_hot_promotions=%" PRIu64
            " aot_lookups=%" PRIu64 " aot_load_hits=%" PRIu64
            " aot_lookup_budget_skips=%" PRIu64 " aot_lookup_ns=%" PRIu64
            " aot_layout_rebuild_ns=%" PRIu64 " aot_lookup_aborts=%" PRIu64
            " tb_tu_bypass=%" PRIu64 " tu_tb_bypass=%" PRIu64
            " qt_compiles=%" PRIu64 " qt_insns=%" PRIu64
            " qt_bytes=%" PRIu64 " qt_ns=%" PRIu64 " qt_samples=%" PRIu64
            " qt_promoted_members=%" PRIu64 " qt_tu_links=%" PRIu64
            " tu_qt_links=%" PRIu64
            " qt_time_samples=%" PRIu64 " tu_time_samples=%" PRIu64
            " tb_time_samples=%" PRIu64 " admission_wait_ns=%" PRIu64
            " admission_ns=%" PRIu64 " admission_rendezvous_ns=%" PRIu64
            " admission_batches=%" PRIu64 " admission_queued_batches=%" PRIu64
            " admission_candidates=%" PRIu64 " admission_merged=%" PRIu64
            " admission_duplicates=%" PRIu64 " admission_coord_stalls=%" PRIu64
            " aot_tb_promotions=%" PRIu64 "\n",
            s.tb_compiles, s.tb_insns, s.tb_bytes, s.tb_ns,
            s.tu_compiles, s.tu_members, s.tu_insns, s.tu_bytes, s.tu_ns,
            s.static_tus, s.static_members,
            s.admitted, s.stale, s.queue_full, s.expired, s.invalidated,
            s.attempts, s.promoted, s.fallback, s.promotion_ns, s.budget_stalls,
            s.tb_samples, s.tu_samples, s.aot_samples, s.promoted_samples,
            s.aot_layout_compiles, s.aot_layout_samples, s.aot_hot_promotions,
            aot.lookups, aot.hits, aot.skips, aot.lookup_ns,
            aot.rebuild_ns, aot.aborts,
            s.tb_tu_bypass, s.tu_tb_bypass,
            s.qt_compiles, s.qt_insns, s.qt_bytes, s.qt_ns, s.qt_samples,
            s.qt_promoted_members, s.qt_tu_links, s.tu_qt_links,
            s.qt_time_samples, s.tu_time_samples, s.tb_time_samples,
            s.admission_wait_ns, s.admission_ns, s.admission_rendezvous_ns,
            s.admission_batches, s.admission_queued_batches,
            s.admission_candidates, s.admission_merged,
            s.admission_duplicates, s.admission_coord_stalls,
            s.aot_tb_promotions);
}

static unsigned tier_env_ns(const char *name, unsigned fallback, unsigned max)
{
    const char *text = getenv(name);
    unsigned value;

    return text && !qemu_strtoui(text, NULL, 10, &value) && value <= max ?
           value : fallback;
}

void latxs_tier_init(void)
{
    const char *stats = getenv("LATS_TIER_STATS");

    if (initialized) {
        return;
    }
    initialized = true;
    const char *trace = getenv("LATS_HOT_LOG");
    trace_promotions = trace && !strcmp(trace, "1");
    stats_enabled = option_tiered || option_aot_hot ||
                    (stats && !strcmp(stats, "1"));
    if (stats_enabled) {
        qemu_mutex_init(&tier_lock);
        if (option_tiered) {
            fast_batch_ns = tier_env_ns("LATS_HOT_FAST_BATCH_NS",
                                       HOT_FAST_BATCH_NS, LATX_HOT_SELECT_NS);
            fast_batch_wait_ns = tier_env_ns("LATS_HOT_FAST_BATCH_WAIT_NS",
                                            HOT_FAST_BATCH_WAIT_NS,
                                            LATX_HOT_SELECT_NS);
            coord_budget_ns = tier_env_ns("LATS_HOT_COORD_BUDGET_NS",
                                          HOT_COORD_BUDGET_NS,
                                          LATX_HOT_WINDOW_NS);
            fprintf(stderr, "[LATS-TIER] fast_batch_ns=%u fast_batch_wait_ns=%u"
                    " coord_budget_ns=%u\n",
                    fast_batch_ns, fast_batch_wait_ns, coord_budget_ns);
        }
#ifdef CONFIG_POSIX
        pthread_atfork(NULL, NULL, latxs_tier_after_fork);
#endif
        atexit(latxs_tier_report);
    }
}

void latxs_tier_record(LatxsTierBackend backend, unsigned members,
                       unsigned insns,
                       unsigned bytes, uint64_t ns)
{
    if (!stats_enabled) {
        return;
    }
    qemu_mutex_lock(&tier_lock);
    if (backend == LATXS_TIER_NATIVE_STATIC_TU) {
        tier_stats.static_tus++;
        tier_stats.static_members += members;
    }
    if (backend == LATXS_TIER_NATIVE_STATIC_TU ||
        backend == LATXS_TIER_NATIVE_TU ||
        backend == LATXS_TIER_NATIVE_AOT_LAYOUT) {
        tier_stats.aot_layout_compiles += backend == LATXS_TIER_NATIVE_AOT_LAYOUT;
        tier_stats.tu_compiles++;
        tier_stats.tu_members += members;
        tier_stats.tu_insns += insns;
        tier_stats.tu_bytes += bytes;
        tier_stats.tu_ns += ns;
    } else {
        tier_stats.tb_compiles++;
        tier_stats.tb_insns += insns;
        tier_stats.tb_bytes += bytes;
        tier_stats.tb_ns += ns;
        if (backend == LATXS_TIER_QUICKTRANS_TB) {
            tier_stats.qt_compiles++;
            tier_stats.qt_insns += insns;
            tier_stats.qt_bytes += bytes;
            tier_stats.qt_ns += ns;
        }
    }
    qemu_mutex_unlock(&tier_lock);
}

void latxs_tier_link(const TranslationBlock *source,
                      const TranslationBlock *target)
{
    bool from_qt = source->quicktrans && !tb_is_tu(source) && tb_is_tu(target);
    bool to_qt = target->quicktrans && !tb_is_tu(target) && tb_is_tu(source);

    if (!stats_enabled || (!from_qt && !to_qt)) {
        return;
    }
    qemu_mutex_lock(&tier_lock);
    tier_stats.qt_tu_links += from_qt;
    tier_stats.tu_qt_links += to_qt;
    qemu_mutex_unlock(&tier_lock);
}

void latxs_tier_link_bypass(bool source_tu)
{
    if (!stats_enabled) {
        return;
    }
    qemu_mutex_lock(&tier_lock);
    if (source_tu) {
        tier_stats.tu_tb_bypass++;
    } else {
        tier_stats.tb_tu_bypass++;
    }
    qemu_mutex_unlock(&tier_lock);
}

void latxs_tier_sample(const TranslationBlock *tb, bool timed)
{
    if (!stats_enabled) {
        return;
    }
    qemu_mutex_lock(&tier_lock);
    if (tb->bool_flags & IS_AOT_TB) {
        tier_stats.aot_samples++;
    } else if (tb_is_tu(tb)) {
        tier_stats.tu_samples++;
        tier_stats.tu_time_samples += timed;
        tier_stats.promoted_samples += qatomic_read(&tb->tier_hot);
    } else {
        tier_stats.tb_samples++;
        tier_stats.tb_time_samples += timed;
        tier_stats.qt_time_samples += timed && tb->quicktrans;
        tier_stats.qt_samples += tb->quicktrans;
    }
    qemu_mutex_unlock(&tier_lock);
}

/*
 * Called with all vCPUs stopped and the code-cache generation checked.
 * QHT returns live objects; the opaque token is only compared, never cast.
 */
static bool hot_tb_match(const void *object, const void *key)
{
    const TranslationBlock *tb = object;
    const LatxHotBlock *b = key;

    return (uintptr_t)tb == b->key.token && tb->pc == b->pc &&
        tb->cs_base == b->cs_base && tb->flags == b->flags &&
        tb_cflags(tb) == b->cflags && tb_page_addr0(tb) == b->phys_pc &&
        tb_page_addr1(tb) == b->phys_page1 && tb->size == b->bytes &&
        tb->icount == b->instructions &&
        b->optimized == (tb_is_tu(tb) && latxs_tu_full_tier(tb)) &&
        latxs_tier_can_promote(tb);
}

static TranslationBlock *hot_live_tb(const LatxHotBlock *b)
{
    uint32_t hash = tb_hash_func(b->phys_pc, b->pc, b->flags,
                                 b->cs_base, b->cflags);
    unsigned count = qemu_tcg_mtcc_enabled() ? MTCC_NR : 1;

    for (unsigned i = 0; i < count; i++) {
        TranslationBlock *tb = qht_lookup_custom(&tb_ctx.htable[i], b, hash,
                                                 hot_tb_match);
        if (tb) {
            return tb;
        }
    }
    return NULL;
}

/* The sampled pointer stays opaque. Reach a private member only through a
 * live sibling of the same owner that was found in the global hash table. */
static TranslationBlock *hot_live_local_tb(const LatxHotBlock *b,
        const LatxHotBlock *blocks, TranslationBlock **live, unsigned count)
{
    if (!b->optimized || !b->owner) {
        return NULL;
    }
    for (unsigned i = 0; i < count; i++) {
        TranslationBlock *anchor = live[i];

        if (anchor && blocks[i].optimized && blocks[i].owner == b->owner &&
            !tb_is_lookup_private(anchor) && tb_tu_identity(anchor) == b->owner) {
            TranslationBlock *tb = latxs_tier_owner_member(anchor, b->pc);

            return tb && tb_is_lookup_private(tb) && hot_tb_match(tb, b) ?
                tb : NULL;
        }
    }
    return NULL;
}

static void tier_admit_batch(const HotBatch *result, uint64_t now)
{
    for (unsigned i = 0; i < result->count; i++) {
        const HotBatchCandidate *c = &result->selected[i];
        const LatxHotBlock *blocks = tier_batch_blocks(result) + c->first;
        TranslationBlock *live[LATX_HOT_MEMBERS];
        unsigned slot = HOT_ADMISSIONS;
        uint64_t budget_epoch = 0;

        /* A full queue or exhausted budget cannot admit this candidate.
         * Check before resolving TBs and hashing guest bytes while every
         * vCPU is stopped. Stale snapshots cancel the reservation below. */
        if (option_tiered) {
            qemu_mutex_lock(&tier_lock);
            for (unsigned j = 0; j < HOT_ADMISSIONS; j++) {
                if (admissions[j].count && now - admissions[j].selected_ns >
                    HOT_RECIPE_TTL_NS) {
                    tier_cancel(&admissions[j]);
                    tier_stats.expired++;
                }
                if (!admissions[j].count) {
                    slot = j;
                    break;
                }
            }
            if (slot == HOT_ADMISSIONS) {
                tier_stats.queue_full++;
            } else if (!latx_hot_budget_reserve(&compile_account, now,
                           qatomic_read(&compile_budget), c->compile_ns)) {
                tier_stats.budget_stalls++;
                slot = HOT_ADMISSIONS;
            } else {
                budget_epoch = compile_account.epoch;
            }
            qemu_mutex_unlock(&tier_lock);
            if (slot == HOT_ADMISSIONS) continue;
        }
        HotAdmission a = { .context = c->seed, .count = c->count,
                           .estimate_ns = c->compile_ns,
                           .selected_ns = now, .budget_epoch = budget_epoch };
        bool valid = c->seed.key.generation == latxs_hot_generation();

        for (unsigned j = 0; valid && j < c->count; j++) {
            live[j] = hot_live_tb(&blocks[j]);
        }
        for (unsigned j = 0; valid && j < c->count; j++) {
            const LatxHotBlock *b = &blocks[j];

            if (!live[j]) {
                live[j] = hot_live_local_tb(b, blocks, live, c->count);
            }
            valid = live[j] && latx_hot_code_mapping(b->pc, b->bytes,
                b->phys_pc, b->phys_page1,
                tb_page_addr0(live[j]), tb_page_addr1(live[j]));
            if (valid) {
                a.quicktrans_members += live[j]->quicktrans;
                a.aot_hot_members += (live[j]->bool_flags & IS_AOT_TB) != 0;
                bool owner_local = tb_is_lookup_private(live[j]);
                a.owner_local_members += owner_local;
                a.members[j] = (LatxsHotMember) {
                    .owner_local = owner_local,
                    .pc = b->pc, .size = b->bytes, .icount = b->instructions,
                    .phys_pc = b->phys_pc, .phys_page1 = b->phys_page1,
                    .executions = b->executions,
                    .code_hash = latx_hot_code_hash(
                        qemu_ram_addr_to_host(b->phys_pc),
                        b->phys_page1 == UINT64_MAX ? NULL :
                            qemu_ram_addr_to_host(b->phys_page1),
                        b->pc, b->bytes),
                };
                memcpy(a.members[j].next_pc, live[j]->next_pc,
                       sizeof(a.members[j].next_pc));
                /* CALL continuations are graph edges even without RAS. */
                if (b->call) {
                    a.members[j].next_pc[1] = live[j]->pc + live[j]->size;
                }
                if (b->optimized) {
                    const TranslationBlock *source = live[j];
                    bool split = source->s_data->last_ir1_type == IR1_TYPE_SPLITED;

                    for (unsigned k = 0; k < 2; k++) {
                        TranslationBlock *member = source->s_data->next_tb[k];
                        bool included = !member;

                        for (unsigned m = 0; member && m < c->count; m++) {
                            if (blocks[m].key.token != (uintptr_t)member) {
                                continue;
                            }
                            included = true;
                            /* The live links are in owner order. Retain the
                             * boundary only with its actual old successor. */
                            if (split && member->pc == source->pc + source->size &&
                                tb_tu_identity(source) == tb_tu_identity(member)) {
                                a.members[j].split_next = m + 1;
                            }
                            break;
                        }
                        valid &= included;
                    }
                }
            }
        }
        /* A graph can see both the canonical and local copy of one key.
         * A single TU cannot publish both copies. Leave its owners live. */
        valid &= !a.owner_local_members ||
                 latx_hot_member_pcs_unique(blocks, c->count);
        if (!valid) {
            qemu_mutex_lock(&tier_lock);
            tier_stats.stale++;
            if (option_tiered) {
                latx_hot_budget_cancel(&compile_account, budget_epoch,
                                        c->compile_ns);
            }
            qemu_mutex_unlock(&tier_lock);
            continue;
        }
        if (!option_tiered) {
            for (unsigned j = 0; j < c->count; j++) {
                qatomic_set(&live[j]->tier_hot, true);
            }
            continue;
        }
        /*
         * Existing invalidation handles FSHT, NJC, direct links and RAS.
         * Publish the recipe afterwards so this deliberate removal cannot
         * delete its own admission. No guest code runs in between.
         */
        qemu_thread_jit_write();
        for (unsigned j = 0; j < c->count; j++) {
            if (!(tb_cflags(live[j]) & CF_INVALID)) {
                tb_phys_invalidate_for_promotion(live[j]);
            }
        }
        qemu_thread_jit_execute();
        qemu_mutex_lock(&tier_lock);
        admissions[slot] = a;
        qatomic_inc(&admission_count);
        tier_stats.admitted++;
        qemu_mutex_unlock(&tier_lock);
    }
}

static void tier_admit_work(CPUState *cpu, run_on_cpu_data data)
{
    HotBatch *head = data.host_ptr;
    uint64_t now = tier_clock();
    uint64_t requested = head->requested_ns, rendezvous = head->rendezvous_ns;
    bool queued = head->queued;
    unsigned candidates = 0, batches = 0;
    RCU_READ_LOCK_GUARD();

    g_assert(cpu_in_exclusive_context(cpu));
    while (head) {
        HotBatch *next = head->next;
        tier_admit_batch(head, now);
        candidates += head->count;
        batches++;
        g_free(head);
        head = next;
    }
    uint64_t elapsed = tier_clock() - now;
    qemu_mutex_lock(&tier_lock);
    tier_stats.admission_batches++;
    tier_stats.admission_queued_batches += queued;
    tier_stats.admission_rendezvous_ns += rendezvous;
    tier_stats.admission_wait_ns += now - requested;
    tier_stats.admission_ns += elapsed;
    tier_stats.admission_candidates += candidates;
    tier_stats.admission_merged += batches - 1;
    if (coord_epoch != now / LATX_HOT_WINDOW_NS) {
        coord_epoch = now / LATX_HOT_WINDOW_NS;
        coord_ns = 0;
    }
    coord_ns += rendezvous + elapsed;
    if (!queued) {
        /* Smooth out a single slow thread handoff. Asynchronous work has
         * no comparable rendezvous measurement. */
        uint64_t wait = MIN(rendezvous, LATX_HOT_WINDOW_NS);
        if (!last_direct_admit_ns || now - last_direct_admit_ns >= LATX_HOT_WINDOW_NS) {
            peer_wait_ns = wait;
        } else {
            peer_wait_ns = (3 * peer_wait_ns + wait) / 4;
        }
        last_direct_admit_ns = now;
    }
    qatomic_set(&work_pending, 0);
    qemu_mutex_unlock(&tier_lock);
}

static bool tier_budget_ready(uint64_t now, uint32_t budget_ns)
{
    uint64_t epoch = now / LATX_HOT_WINDOW_NS;

    if (coord_budget_ns && coord_epoch == epoch && coord_ns >= coord_budget_ns) {
        tier_stats.admission_coord_stalls++;
        return false;
    }
    return budget_ns && (compile_account.epoch != epoch ||
                         compile_account.spent_ns < budget_ns);
}

bool latxs_tier_ready(uint64_t now_ns, uint32_t budget_ns)
{
    if (qatomic_read(&work_pending) ||
        qatomic_read(&admission_count) >= HOT_ADMISSIONS) {
        return false;
    }
    /* Actual compilation may exhaust this window before more counters fire.
     * Keep observing them, but do not repeatedly build graphs and stop all
     * vCPUs for work that admission must reject. A new window is immediately
     * eligible; this read does not alter outstanding reservation accounting. */
    qemu_mutex_lock(&tier_lock);
    bool ready = tier_budget_ready(now_ns, budget_ns);
    qemu_mutex_unlock(&tier_lock);
    return ready;
}

/* Keep the ordinary on-disk TB format. Only the live cache may be upgraded. */
bool latxs_tier_aot_tb_enabled(void)
{
    return option_tiered && option_sys_aot && option_aot_load &&
           !option_aot_save && !option_aot_hot && !aot_tu_requested() &&
           !option_llvm_aot;
}

bool latxs_tier_aot_tb_pending(void)
{
    return qatomic_read(&admission_count) && latxs_tier_aot_tb_enabled();
}

bool latxs_tier_pending(void)
{
    return qatomic_load_acquire(&pending_work) != NULL;
}

/* The main LAT execution loop has discarded its last TB before calling here.
 * Drop RCU and the running state before waiting for exclusivity. Only copied
 * snapshots survive that interval; admission rechecks generation and QHT.
 * Any vCPU may claim the work, so timer selection need not wake an idle vCPU
 * and round-trip through its BQL work queue while another vCPU runs hot code. */
void latxs_tier_run_pending(CPUState *cpu)
{
    HotBatch *batch = qatomic_xchg(&pending_work, NULL);
    if (!batch) return;
    if (qemu_mutex_iothread_locked()) {
        batch->queued = true;
        async_safe_run_on_cpu(cpu, tier_admit_work,
                              RUN_ON_CPU_HOST_PTR(batch));
        return;
    }
    g_assert(cpu == current_cpu && cpu->running);
    rcu_read_unlock();
    cpu_exec_end(cpu);
    uint64_t rendezvous_start = tier_clock();
    start_exclusive();
    batch->rendezvous_ns = tier_clock() - rendezvous_start;
    tier_admit_work(cpu, RUN_ON_CPU_HOST_PTR(batch));
    end_exclusive();
    cpu_exec_start(cpu);
    rcu_read_lock();
}

/* Called with tier_lock held. The copied snapshots remain private until
 * publication and must be validated again inside the exclusive section. */
static void tier_publish_work(void)
{
    HotBatch *batch = staged_head;

    staged_head = staged_tail = NULL;
    staged_count = 0;
    qatomic_set(&staged_until, 0);
    qatomic_set(&work_pending, 1);
    qatomic_store_release(&pending_work, batch);
}

static void tier_request_dispatch(CPUState *cpu)
{
    CPUState *other;

    CPU_FOREACH(other) {
        if (qatomic_read(&other->running) &&
            (qatomic_read(&((CPUX86State *)other->env_ptr)->hflags) &
             HF_CPL_MASK) == HF_CPL_MASK) {
            cpu = other;
            break;
        }
    }
    lats_request_tb_exit(cpu);
}

void latxs_tier_drain_fast(CPUState *cpu, uint64_t now)
{
    uint64_t until = qatomic_read(&staged_until);
    bool publish;

    if (!until || now < until) {
        return;
    }
    qemu_mutex_lock(&tier_lock);
    publish = staged_head && now >= qatomic_read(&staged_until);
    if (publish) {
        tier_publish_work();
    }
    qemu_mutex_unlock(&tier_lock);
    if (publish) {
        tier_request_dispatch(cpu);
    }
}

/* Fast notifications from different blocks of the same loop often describe
 * the same upgrade. Leave other overlaps to the live admission checks. */
static bool tier_fast_duplicate(const LatxHotCandidate *c)
{
    for (const HotBatch *b = staged_head; b; b = b->next) {
        const HotBatchCandidate *old = &b->selected[0];
        const LatxHotBlock *blocks = tier_batch_blocks(b);

        if (old->seed.key.cr3 != c->seed.key.cr3 ||
            old->seed.key.generation != c->seed.key.generation) {
            continue;
        }
        for (unsigned i = 0; i < old->count; i++) {
            if (blocks[i].key.token == c->seed.key.token) {
                return true;
            }
        }
    }
    return false;
}

static void tier_submit(CPUState *cpu, const LatxHotCandidate *candidates,
                        unsigned count, uint32_t budget_ns, bool fast)
{
    bool publish;
    uint64_t now;

    if ((!option_tiered && !option_aot_hot) || !count ||
        qatomic_read(&work_pending)) {
        return;
    }
    now = tier_clock();
    qemu_mutex_lock(&tier_lock);
    if (qatomic_read(&work_pending) ||
        (option_tiered && !tier_budget_ready(now, budget_ns))) {
        qemu_mutex_unlock(&tier_lock);
        return;
    }
    if (fast && staged_head && tier_fast_duplicate(candidates)) {
        tier_stats.admission_duplicates++;
        qemu_mutex_unlock(&tier_lock);
        return;
    }
    /* Cheap handoffs (common with one active guest CPU) should not delay
     * hot code. Keep an already staged batch together until publication. */
    bool collect = fast && fast_batch_ns &&
        (staged_head || !fast_batch_wait_ns ||
         (last_direct_admit_ns && now - last_direct_admit_ns < LATX_HOT_WINDOW_NS &&
          peer_wait_ns >= fast_batch_wait_ns));
    count = MIN(count, LATX_HOT_SELECTED - staged_count);
    HotBatch *batch = tier_copy_batch(candidates, count);
    batch->requested_ns = now;
    if (staged_tail) {
        staged_tail->next = batch;
    } else {
        staged_head = batch;
        qatomic_set(&staged_until, now + fast_batch_ns);
    }
    staged_tail = batch;
    staged_count += count;
    qatomic_set(&compile_budget, budget_ns);
    publish = !collect || staged_count >= HOT_FAST_BATCH_MAX;
    if (publish) {
        tier_publish_work();
    }
    qemu_mutex_unlock(&tier_lock);
    if (publish && !qemu_cpu_is_self(cpu)) {
        tier_request_dispatch(cpu);
    }
}

void latxs_tier_select(CPUState *cpu, const LatxHotResult *result,
                       uint32_t budget_ns)
{
    tier_submit(cpu, result->selected, result->reasons[LATX_HOT_SELECT],
                budget_ns, false);
}

void latxs_tier_select_one(CPUState *cpu, const LatxHotCandidate *candidate,
                           uint32_t budget_ns)
{
    tier_submit(cpu, candidate, 1, budget_ns, true);
}

bool latxs_tier_take(CPUState *cpu, vaddr pc, uint64_t cs_base,
                     uint32_t flags, uint32_t cflags, LatxsHotRecipe *recipe)
{
    CPUX86State *env = cpu->env_ptr;
    uint64_t cr3 = env->cr[3];
    uint64_t now, generation;

    if (!qatomic_read(&admission_count)) {
        return false;
    }
    now = tier_clock();
    generation = latxs_hot_generation();

    if (env->cr[4] & CR4_PCIDE_MASK) {
        cr3 &= ~0xfffULL;
    }
    qemu_mutex_lock(&tier_lock);
    for (unsigned i = 0; i < HOT_ADMISSIONS; i++) {
        HotAdmission *a = &admissions[i];
        if (!a->count) {
            continue;
        }
        if (now - a->selected_ns > HOT_RECIPE_TTL_NS ||
            a->context.key.generation != generation) {
            tier_cancel(a);
            tier_stats.expired++;
            continue;
        }
        if (cr3 != a->context.key.cr3 || flags != a->context.flags ||
            cs_base != a->context.cs_base || cflags != a->context.cflags) {
            continue;
        }
        for (unsigned j = 0; j < a->count; j++) {
            if (a->members[j].pc != pc) {
                continue;
            }
            *recipe = (LatxsHotRecipe) { .count = a->count,
                .quicktrans_members = a->quicktrans_members,
                .aot_hot_members = a->aot_hot_members,
                .owner_local_members = a->owner_local_members,
                .selected_ns = a->selected_ns, .budget_epoch = a->budget_epoch,
                .budget_reservation_ns = a->estimate_ns };
            memcpy(recipe->members, a->members,
                   a->count * sizeof(a->members[0]));
            a->count = 0;
            qatomic_dec(&admission_count);
            tier_stats.attempts++;
            qemu_mutex_unlock(&tier_lock);
            return true;
        }
    }
    qemu_mutex_unlock(&tier_lock);
    return false;
}

void latxs_tier_promoted(const TranslationBlock *tb,
                         const LatxsHotRecipe *recipe, uint64_t ns)
{
    bool success = tb_is_tu(tb) && qatomic_read(&tb->tier_hot) &&
                   !(tb->bool_flags & IS_AOT_TB) &&
                   !(tb_cflags(tb) & (CF_INVALID | CF_NO_ACTIVE));

    qemu_mutex_lock(&tier_lock);
    tier_stats.promoted += success;
    if (success) {
        tier_stats.qt_promoted_members += recipe->quicktrans_members;
        if (recipe->aot_hot_members) {
            if (latxs_tier_aot_tb_enabled()) {
                tier_stats.aot_tb_promotions++;
            } else {
                tier_stats.aot_hot_promotions++;
            }
        }
    }
    tier_stats.fallback += !success;
    tier_stats.promotion_ns += ns;
    latx_hot_budget_settle(&compile_account, tier_clock(), recipe->budget_epoch,
                            recipe->budget_reservation_ns, ns);
    qemu_mutex_unlock(&tier_lock);
    if (trace_promotions) {
        fprintf(stderr, "[LATS-PROMOTE] pc=0x%" PRIx64
                " result=%s members=%u compile_ns=%" PRIu64
                " selection_to_publish_ns=%" PRIu64
                " source_local_members=%u source_qt_members=%u"
                " source_aot_hot_members=%u\n", tb->pc,
                success ? "tu" : "fallback", recipe->count, ns,
                tier_clock() - recipe->selected_ns, recipe->owner_local_members,
                recipe->quicktrans_members, recipe->aot_hot_members);
    }
}

void latxs_tier_invalidate(const TranslationBlock *tb)
{
    if (!option_tiered || !qatomic_read(&admission_count)) {
        return;
    }
    qemu_mutex_lock(&tier_lock);
    for (unsigned i = 0; i < HOT_ADMISSIONS; i++) {
        HotAdmission *a = &admissions[i];
        for (unsigned j = 0; j < a->count; j++) {
            const LatxsHotMember *m = &a->members[j];
            if (latx_hot_code_overlap(m->phys_pc, m->phys_page1, m->size,
                    tb_page_addr0(tb), tb_page_addr1(tb), tb->size)) {
                tier_cancel(a);
                tier_stats.invalidated++;
                break;
            }
        }
    }
    qemu_mutex_unlock(&tier_lock);
}

void latxs_tier_flush(void)
{
    if (stats_enabled) {
        qemu_mutex_lock(&tier_lock);
        for (unsigned i = 0; i < HOT_ADMISSIONS; i++) {
            if (admissions[i].count) tier_cancel(&admissions[i]);
        }
        memset(admissions, 0, sizeof(admissions));
        qatomic_set(&admission_count, 0);
        while (staged_head) {
            HotBatch *batch = staged_head;
            staged_head = batch->next;
            g_free(batch);
        }
        staged_tail = NULL;
        staged_count = 0;
        qatomic_set(&staged_until, 0);
        qemu_mutex_unlock(&tier_lock);
    }
}
