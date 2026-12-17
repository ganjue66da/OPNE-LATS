/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef LATX_HOTNESS_H
#define LATX_HOTNESS_H

#include <stdbool.h>
#include <stdint.h>

/* One credited sample represents one nominal sampling interval. */
/* System LAT reserves unused TB exit tag 2 for pre-instruction hot counters.
 * The reason is carried by the return value, never inferred from shared TB data. */
#define LATX_HOT_COUNTER_EXIT 2
#define LATX_HOT_SAMPLE_NS 10000000u
#define LATX_HOT_EXEC_COUNT 1024u
#define LATX_HOT_COUNTER_QUANTUM 256u
#define LATX_HOT_SELECT_NS 20000000u
#define LATX_HOT_EXEC_LIMIT 65536u
#define LATX_HOT_SUPPORT_COUNT 16u
#define LATX_HOT_EXEC_GAIN_NS 100u
#define LATX_HOT_RECENT_NS 250000000ULL
#define LATX_HOT_WINDOW_NS 1000000000u
#define LATX_HOT_BUDGET_NS 200000000u
#define LATX_HOT_WAYS 8
#define LATX_HOT_SETS 2048
#define LATX_HOT_SEEDS 128
#define LATX_HOT_MEMBERS 256
#define LATX_HOT_GRAPH 512
#define LATX_HOT_MAX_INSNS 2048
#define LATX_HOT_RETURN_BLOCKS 4
#define LATX_HOT_RETURN_INSNS 32
#define LATX_HOT_PAGE_BITS 12
#define LATX_HOT_SELECTED 32
#define LATX_HOT_REJECTED 4
#define LATX_HOT_MIN_NS (3 * LATX_HOT_SAMPLE_NS)
#define LATX_HOT_MAX_NS 1000000000000ULL

/* Repeated counter exits back off geometrically after the first evidence.
 * Keep a finite 4096-invocation ceiling so an initially unprofitable region
 * is reconsidered as its execution frequency grows. */
static inline uint32_t latx_hot_counter_mask(uint32_t executions,
                                             uint32_t initial_quantum)
{
    uint32_t quantum = initial_quantum;
    while (quantum < 4096 && quantum <= executions) {
        quantum <<= 1;
    }
    return quantum - 1;
}

/* Transient identity-to-node index for bounded CFG capture and selection.
 * At most GRAPH keys occupy twice as many slots. A full traversal still finds
 * existing nodes, but never inserts unvisited successors beyond its bound. */
typedef struct LatxHotGraphIndex {
    uintptr_t tokens[LATX_HOT_GRAPH * 2];
    uint16_t nodes[LATX_HOT_GRAPH * 2];
} LatxHotGraphIndex;

static inline unsigned latx_hot_graph_node(LatxHotGraphIndex *index,
                                            uintptr_t token, unsigned next)
{
    if (!token) return LATX_HOT_GRAPH;
    uint64_t hash = token;
    hash = (hash ^ (hash >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    hash = (hash ^ (hash >> 27)) * UINT64_C(0x94d049bb133111eb);
    unsigned slot = (hash ^ (hash >> 31)) & (LATX_HOT_GRAPH * 2 - 1);
    while (index->tokens[slot]) {
        if (index->tokens[slot] == token) return index->nodes[slot];
        slot = (slot + 1) & (LATX_HOT_GRAPH * 2 - 1);
    }
    if (next < LATX_HOT_GRAPH) {
        index->tokens[slot] = token;
        index->nodes[slot] = next;
    }
    return next;
}

typedef struct LatxHotKey {
    uintptr_t token;
    uint64_t cr3;
    uint64_t generation;
} LatxHotKey;

/* Tokens are identities, never pointers to dereference in the policy. */
typedef struct LatxHotBlock {
    LatxHotKey key;
    uintptr_t links[2];
    uintptr_t owner; /* Runtime native TU identity. */
    uintptr_t owner_links[2]; /* Whole optimized-TU invalidation closure. */
    uint64_t pc, phys_pc, phys_page1, cs_base;
    uint32_t flags, cflags;
    uint16_t instructions, bytes;
    uint32_t executions; /* Frequency evidence, never fabricated time heat. */
    bool eligible, optimized, owner_local, call, returns;
} LatxHotBlock;

typedef struct LatxHotEntry {
    LatxHotBlock block;
    uint32_t active_slot; /* One-based slot; graph-only metadata is not a seed. */
    bool fast_attempted; /* First frequency proof gets one unthrottled attempt. */
    uint64_t heat_ns;
    uint32_t executions; /* Decaying frequency score, independent of metadata. */
    uint32_t counter_max; /* High-water mark for the live cumulative counter. */
    uint64_t epoch, execution_epoch, observed_ns, counter_ns;
} LatxHotEntry;

typedef struct LatxHotTable {
    LatxHotEntry entries[LATX_HOT_SETS][LATX_HOT_WAYS];
    uint32_t active[LATX_HOT_SETS * LATX_HOT_WAYS];
    uint32_t active_count;
    uint64_t generation, now_ns;
} LatxHotTable;

typedef enum LatxHotReason {
    LATX_HOT_SELECT,
    LATX_HOT_COLD,
    LATX_HOT_INELIGIBLE,
    LATX_HOT_UNPROFITABLE,
    LATX_HOT_OVERLAP,
    LATX_HOT_BUDGET,
    LATX_HOT_LIMIT,
    LATX_HOT_CURRENT, /* Already optimized; no new members. */
    LATX_HOT_REASON_COUNT,
} LatxHotReason;

typedef struct LatxHotCandidate {
    LatxHotBlock seed;
    LatxHotKey members[LATX_HOT_MEMBERS];
    uint64_t member_pc[LATX_HOT_MEMBERS];
    LatxHotBlock blocks[LATX_HOT_MEMBERS];
    uint64_t heat_ns, saved_ns, executions;
    uint32_t compile_ns;
    uint16_t instructions;
    unsigned count;
    LatxHotReason reason;
} LatxHotCandidate;

typedef struct LatxHotPolicy {
    uint32_t budget_ns, min_heat_ns;
    uint32_t compile_fixed_ns;
    uint32_t compile_ns_per_insn;
    uint16_t gain_permille;
} LatxHotPolicy;

/* Initial hypotheses, not measured compile costs or speedup. */
#define LATX_HOT_POLICY_DEFAULT \
    { LATX_HOT_BUDGET_NS, LATX_HOT_MIN_NS, 50000, 2000, 100 }

/* Callers serialize access. Reservations belong to a specific time window. */
typedef struct LatxHotBudget {
    uint64_t epoch, spent_ns;
} LatxHotBudget;

bool latx_hot_budget_reserve(LatxHotBudget *budget, uint64_t now_ns,
                             uint32_t limit_ns, uint32_t estimate_ns);
void latx_hot_budget_cancel(LatxHotBudget *budget, uint64_t epoch,
                            uint32_t reservation_ns);
void latx_hot_budget_settle(LatxHotBudget *budget, uint64_t now_ns,
                            uint64_t epoch, uint32_t reservation_ns,
                            uint64_t actual_ns);

typedef struct LatxHotResult {
    LatxHotCandidate selected[LATX_HOT_SELECTED];
    LatxHotCandidate rejected[LATX_HOT_REJECTED];
    unsigned reasons[LATX_HOT_REASON_COUNT];
    uint32_t spent_ns;
} LatxHotResult;

bool latx_hot_member_pcs_unique(const LatxHotBlock *blocks, unsigned count);
void latx_hot_track(LatxHotTable *table, const LatxHotBlock *block,
                    uint64_t epoch);
void latx_hot_observe_counter(LatxHotTable *table, const LatxHotBlock *block,
                               uint64_t epoch);
void latx_hot_observe(LatxHotTable *table, const LatxHotBlock *block,
                      uint64_t epoch);
unsigned latx_hot_forget(LatxHotTable *table, uintptr_t token);
bool latx_hot_start_fast(LatxHotTable *table, LatxHotKey key);
void latx_hot_reset(LatxHotTable *table);
bool latx_hot_candidate(const LatxHotTable *table, LatxHotKey key,
                         uint64_t epoch, const LatxHotPolicy *policy,
                         LatxHotCandidate *candidate);
typedef struct LatxHotScratch {
    LatxHotCandidate candidates[LATX_HOT_SEEDS];
} LatxHotScratch;

void latx_hot_select(const LatxHotTable *table, uint64_t epoch,
                     const LatxHotPolicy *policy, LatxHotScratch *scratch,
                     LatxHotResult *result);
const char *latx_hot_reason_name(LatxHotReason reason);

#endif
