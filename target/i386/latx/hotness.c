/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "latx-hotness.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>

static void hot_budget_refresh(LatxHotBudget *budget, uint64_t now_ns)
{
    uint64_t epoch = now_ns / LATX_HOT_WINDOW_NS;
    if (budget->epoch != epoch) {
        budget->epoch = epoch;
        budget->spent_ns = 0;
    }
}

bool latx_hot_budget_reserve(LatxHotBudget *budget, uint64_t now_ns,
                             uint32_t limit_ns, uint32_t estimate_ns)
{
    hot_budget_refresh(budget, now_ns);
    if (!limit_ns || budget->spent_ns + estimate_ns > limit_ns) return false;
    budget->spent_ns += estimate_ns;
    return true;
}

void latx_hot_budget_cancel(LatxHotBudget *budget, uint64_t epoch,
                            uint32_t reservation_ns)
{
    if (budget->epoch == epoch) budget->spent_ns -= reservation_ns;
}

void latx_hot_budget_settle(LatxHotBudget *budget, uint64_t now_ns,
                            uint64_t epoch, uint32_t reservation_ns,
                            uint64_t actual_ns)
{
    hot_budget_refresh(budget, now_ns);
    latx_hot_budget_cancel(budget, epoch, reservation_ns);
    budget->spent_ns += actual_ns;
}

static unsigned hot_set(uintptr_t token)
{
    uint64_t hash = token;

    /* Runtime TBs may be aligned or laid out at regular strides. */
    hash = (hash ^ (hash >> 30)) * 0xbf58476d1ce4e5b9ULL;
    hash = (hash ^ (hash >> 27)) * 0x94d049bb133111ebULL;
    return (hash ^ (hash >> 31)) & (LATX_HOT_SETS - 1);
}

static bool key_eq(LatxHotKey a, LatxHotKey b)
{
    return a.token == b.token && a.cr3 == b.cr3 &&
           a.generation == b.generation;
}

static uint64_t hot_heat(const LatxHotEntry *entry, uint64_t epoch)
{
    uint64_t age = epoch > entry->epoch ? epoch - entry->epoch : 0;

    return age < 64 ? entry->heat_ns >> age : 0;
}

static uint32_t hot_decayed_count(const LatxHotEntry *entry, uint64_t epoch)
{
    uint64_t age = epoch > entry->execution_epoch ?
                   epoch - entry->execution_epoch : 0;
    return age < 32 ? entry->executions >> age : 0;
}

static bool hot_recent(uint64_t now, uint64_t observation)
{
    return now <= observation || now - observation <= LATX_HOT_RECENT_NS;
}

static uint32_t hot_executions(const LatxHotEntry *entry, uint64_t epoch,
                               uint64_t now)
{
    return hot_recent(now, entry->counter_ns) ?
        hot_decayed_count(entry, epoch) : 0;
}

static uint64_t hot_rank(const LatxHotEntry *entry, uint64_t epoch,
                         uint64_t now)
{
    /* Preserve frequency magnitude. A single threshold bit let weak old
     * counters tie the hottest loops and crowd them out of the seed bound. */
    uint64_t executions = hot_executions(entry, epoch, now);
    return hot_heat(entry, epoch) + (executions >= LATX_HOT_EXEC_COUNT ?
        executions * LATX_HOT_EXEC_GAIN_NS * 10 : 0);
}

static const LatxHotEntry *hot_find(const LatxHotTable *table, LatxHotKey key)
{
    const LatxHotEntry *set = table->entries[hot_set(key.token)];

    for (unsigned i = 0; key.token && i < LATX_HOT_WAYS; i++) {
        if (key_eq(set[i].block.key, key)) {
            return &set[i];
        }
    }
    return NULL;
}

static LatxHotEntry *hot_entry_at(LatxHotTable *table, uint32_t index)
{
    return &table->entries[index / LATX_HOT_WAYS][index % LATX_HOT_WAYS];
}

static void hot_active_remove(LatxHotTable *table, LatxHotEntry *entry)
{
    if (!entry->active_slot) return;
    unsigned slot = entry->active_slot - 1;
    uint32_t moved = table->active[--table->active_count];
    table->active[slot] = moved;
    hot_entry_at(table, moved)->active_slot = slot + 1;
    entry->active_slot = 0;
}

static void hot_update(LatxHotTable *table, const LatxHotBlock *block,
                        uint64_t epoch, bool sampled, bool frequency)
{
    unsigned set_id = hot_set(block->key.token);
    LatxHotEntry *set = table->entries[set_id];
    unsigned victim = 0;
    uint64_t least = UINT64_MAX;
    bool found = false;

    if (!block->key.token || block->key.generation != table->generation) {
        return;
    }
    for (unsigned i = 0; i < LATX_HOT_WAYS; i++) {
        if (key_eq(set[i].block.key, block->key)) {
            victim = i;
            found = true;
            break;
        }
        /* Keep recent samples and live owner metadata ahead of graph-only nodes. */
        uint64_t weight = hot_heat(&set[i], epoch) +
            (hot_executions(&set[i], epoch, table->now_ns) >=
             LATX_HOT_EXEC_COUNT ? LATX_HOT_MIN_NS : 0) +
            (set[i].block.optimized &&
             (epoch <= set[i].epoch || epoch - set[i].epoch <= 2));

        if (weight < least ||
            (weight == least && !set[i].block.key.token)) {
            victim = i;
            least = weight;
        }
    }

    LatxHotEntry *entry = &set[victim];
    uint32_t previous = found ? entry->counter_max : 0;
    bool advanced = frequency && block->executions > previous;
    bool observed = sampled || advanced;
    if (!observed && !found && least) {
        return; /* Metadata must not evict a sampled entry. */
    }
    if (!found) {
        hot_active_remove(table, entry);
        *entry = (LatxHotEntry){ 0 };
    }
    if (observed && !entry->active_slot) {
        table->active[table->active_count++] = set_id * LATX_HOT_WAYS + victim;
        entry->active_slot = table->active_count;
    }
    if (observed) {
        entry->observed_ns = table->now_ns;
    }
    if (advanced) {
        /* The TB counter is cumulative and may go backwards on another vCPU.
         * Credit only newly observed executions, regardless of snapshot source. */
        entry->executions = hot_executions(entry, epoch, table->now_ns) +
                            (block->executions - previous);
        entry->counter_max = block->executions;
        entry->execution_epoch = epoch;
        entry->counter_ns = table->now_ns;
    }
    uint64_t heat = hot_heat(entry, epoch);
    uint64_t credit = sampled ? LATX_HOT_SAMPLE_NS : 0;
    entry->heat_ns = heat < LATX_HOT_MAX_NS - credit ?
                     heat + credit : LATX_HOT_MAX_NS;
    entry->epoch = epoch;
    entry->block = *block;
}

void latx_hot_observe(LatxHotTable *table, const LatxHotBlock *block,
                      uint64_t epoch)
{
    hot_update(table, block, epoch, true, false);
}

void latx_hot_track(LatxHotTable *table, const LatxHotBlock *block,
                    uint64_t epoch)
{
    hot_update(table, block, epoch, false, false);
}

void latx_hot_observe_counter(LatxHotTable *table, const LatxHotBlock *block,
                               uint64_t epoch)
{
    hot_update(table, block, epoch, false, true);
}

/* The shared time throttle may belong to another hot region. Give a newly
 * frequent live block one immediate attempt before geometric counters can
 * saturate and stop notifying. Tracking/observing the same identity must
 * preserve this bit; eviction, invalidation and flush reset it. */
bool latx_hot_start_fast(LatxHotTable *table, LatxHotKey key)
{
    LatxHotEntry *entry = (LatxHotEntry *)hot_find(table, key);
    if (!entry || !entry->block.eligible || entry->block.optimized ||
        entry->block.key.generation != table->generation ||
        hot_executions(entry, entry->epoch, table->now_ns) < LATX_HOT_EXEC_COUNT || entry->fast_attempted) {
        return false;
    }
    entry->fast_attempted = true;
    return true;
}

unsigned latx_hot_forget(LatxHotTable *table, uintptr_t token)
{
    LatxHotEntry *set = table->entries[hot_set(token)];
    unsigned n = 0;

    for (unsigned i = 0; token && i < LATX_HOT_WAYS; i++) {
        if (set[i].block.key.token == token) {
            hot_active_remove(table, &set[i]);
            memset(&set[i], 0, sizeof(set[i]));
            n++;
        }
    }
    return n;
}

void latx_hot_reset(LatxHotTable *table)
{
    ++table->generation;
    table->active_count = 0;
    memset(table->entries, 0, sizeof(table->entries));
}

static int cmp_u64(uint64_t a, uint64_t b)
{
    return (a > b) - (a < b);
}

static int hot_pc_cmp(const void *a, const void *b)
{
    return cmp_u64(*(const uint64_t *)a, *(const uint64_t *)b);
}

bool latx_hot_member_pcs_unique(const LatxHotBlock *blocks, unsigned count)
{
    uint64_t pcs[LATX_HOT_MEMBERS];

    for (unsigned i = 0; i < count; i++) {
        pcs[i] = blocks[i].pc;
    }
    qsort(pcs, count, sizeof(pcs[0]), hot_pc_cmp);
    for (unsigned i = 1; i < count; i++) {
        if (pcs[i] == pcs[i - 1]) {
            return false;
        }
    }
    return true;
}

static int block_order(const LatxHotBlock *a, const LatxHotBlock *b)
{
    int cmp = cmp_u64(a->key.cr3, b->key.cr3);

    if (!cmp) {
        cmp = cmp_u64(a->pc, b->pc);
    }
    if (!cmp) {
        cmp = cmp_u64(a->phys_pc, b->phys_pc);
    }
    return cmp ? cmp : cmp_u64(a->key.token, b->key.token);
}

static bool has_member(const LatxHotCandidate *c, LatxHotKey key)
{
    for (unsigned i = 0; i < c->count; i++) {
        if (key_eq(key, c->members[i])) {
            return true;
        }
    }
    return false;
}

static void add_member(LatxHotCandidate *c, const LatxHotEntry *entry,
                       uint64_t epoch, uint64_t now)
{
    c->blocks[c->count] = entry->block;
    c->members[c->count] = entry->block.key;
    c->member_pc[c->count++] = entry->block.pc;
    c->instructions += entry->block.instructions;
    c->heat_ns += hot_heat(entry, epoch);
    c->executions += hot_executions(entry, epoch, now);
}

/* Reverse CFG worklists visit each live edge once. A forward BFS layout can
 * make repeated backwards reachability scans quadratic on long loops. */
typedef struct HotReverse {
    int head[LATX_HOT_GRAPH], next[LATX_HOT_GRAPH * 2];
    unsigned source[LATX_HOT_GRAPH * 2];
} HotReverse;

static void hot_reverse_init(HotReverse *reverse, const int edges[][2],
                              unsigned count)
{
    memset(reverse->head, -1, sizeof(reverse->head));
    for (unsigned i = 0; i < count; i++) {
        for (unsigned j = 0; j < 2; j++) {
            int dst = edges[i][j];
            if (dst < 0) continue;
            unsigned edge = i * 2 + j;
            reverse->source[edge] = i;
            reverse->next[edge] = reverse->head[dst];
            reverse->head[dst] = edge;
        }
    }
}

static void hot_reverse_reach(const HotReverse *reverse, bool *reached,
                               const bool *blocked, unsigned count)
{
    unsigned queue[LATX_HOT_GRAPH], first = 0, end = 0;
    for (unsigned i = 0; i < count; i++) {
        if (reached[i]) queue[end++] = i;
    }
    while (first < end) {
        unsigned dst = queue[first++];
        for (int edge = reverse->head[dst]; edge >= 0;
             edge = reverse->next[edge]) {
            unsigned src = reverse->source[edge];
            if (!reached[src] && (!blocked || !blocked[src])) {
                reached[src] = true;
                queue[end++] = src;
            }
        }
    }
}

typedef struct HotComponents {
    int index[LATX_HOT_GRAPH], low[LATX_HOT_GRAPH];
    int component[LATX_HOT_GRAPH], stack[LATX_HOT_GRAPH];
    unsigned size[LATX_HOT_GRAPH], serial, depth, count;
    bool active[LATX_HOT_GRAPH];
} HotComponents;

static void hot_component_visit(unsigned node, const int edges[][2],
                                HotComponents *s)
{
    s->index[node] = s->low[node] = ++s->serial;
    s->stack[s->depth++] = node;
    s->active[node] = true;
    for (unsigned j = 0; j < 2; j++) {
        int dst = edges[node][j];
        if (dst < 0) {
            continue;
        }
        if (!s->index[dst]) {
            hot_component_visit(dst, edges, s);
            if (s->low[dst] < s->low[node]) s->low[node] = s->low[dst];
        } else if (s->active[dst] && s->index[dst] < s->low[node]) {
            s->low[node] = s->index[dst];
        }
    }
    if (s->low[node] == s->index[node]) {
        unsigned member;
        do {
            member = s->stack[--s->depth];
            s->active[member] = false;
            s->component[member] = s->count;
            s->size[s->count]++;
        } while (member != node);
        s->count++;
    }
}

static bool build_candidate_inner(const LatxHotTable *table,
                            const LatxHotEntry *seed, uint64_t epoch,
                            const LatxHotPolicy *policy, LatxHotCandidate *c,
                            bool join_old_loop)
{
    uint64_t compile_ns;
    uint64_t now = table->now_ns;
    /* Only [0, count) is published. Avoid clearing the large member arrays
     * for every seed; add_member initializes every live element. */
    c->count = c->instructions = 0;
    c->heat_ns = c->executions = c->saved_ns = 0;
    c->compile_ns = 0;
    c->reason = LATX_HOT_COLD;
    c->seed = seed->block;
    add_member(c, seed, epoch, now);

    /*
     * A sampled seed admits its observed loop, including loop members that
     * weren't themselves hit by the time sampler. A cold one-way exit stays
     * outside this region. An independently frequent successor loop can join
     * only with its complete SCC and, if optimized, complete owner below.
     * This is a bounded SCC search, not speculative instruction decoding.
     */
    const LatxHotEntry *graph[LATX_HOT_GRAPH] = { seed };
    LatxHotGraphIndex graph_index = {0};
    latx_hot_graph_node(&graph_index, seed->block.key.token, 0);
    int edges[LATX_HOT_GRAPH][2];
    bool returns[LATX_HOT_GRAPH] = { true };
    unsigned count = 1;
    bool old_reachable = false;

    memset(edges, -1, sizeof(edges));
    for (unsigned i = 0; i < count; i++) {
        old_reachable |= graph[i]->block.optimized;
        for (unsigned j = 0; j < 2; j++) {
            LatxHotKey key = seed->block.key;
            key.token = graph[i]->block.links[j];
            const LatxHotEntry *dst = hot_find(table, key);
            if (!dst || !dst->block.eligible || !dst->block.instructions ||
                dst->block.flags != seed->block.flags ||
                dst->block.cflags != seed->block.cflags ||
                dst->block.cs_base != seed->block.cs_base ||
                (epoch > dst->epoch && epoch - dst->epoch > 2)) {
                continue;
            }
            unsigned k = latx_hot_graph_node(&graph_index,
                                                dst->block.key.token, count);
            if (k == count && count < LATX_HOT_GRAPH) {
                graph[count++] = dst;
            }
            if (k < count) {
                edges[i][j] = k;
            }
        }
    }
    HotReverse reverse;
    hot_reverse_init(&reverse, edges, count);
    hot_reverse_reach(&reverse, returns, NULL, count);
    bool changed;
    for (unsigned i = 1; i < count && c->count < LATX_HOT_MEMBERS; i++) {
        const LatxHotEntry *dst = graph[i];
        if (returns[i] && (join_old_loop || !dst->block.optimized) &&
            c->instructions + dst->block.instructions <= LATX_HOT_MAX_INSNS) {
            add_member(c, dst, epoch, now);
        }
    }

    /* Connect sampled acyclic anchors through live intervening blocks.
     * A separately hot loop must still be selected with its whole SCC. */
    HotComponents components = { 0 };
    bool joined[LATX_HOT_GRAPH] = { false };
    bool to_hot[LATX_HOT_GRAPH] = { false };
    bool cyclic[LATX_HOT_GRAPH] = { false };
    unsigned tail_blocks[LATX_HOT_GRAPH] = { 0 };
    unsigned tail_insns[LATX_HOT_GRAPH] = { 0 };
    for (unsigned i = 0; i < c->count; i++) {
        unsigned node = latx_hot_graph_node(&graph_index,
                                  c->members[i].token, LATX_HOT_GRAPH);
        assert(node < count);
        joined[node] = true;
    }
    for (unsigned i = 0; i < count; i++) {
        if (!components.index[i]) hot_component_visit(i, edges, &components);
    }
    for (unsigned i = 0; i < count; i++) {
        cyclic[i] = components.size[components.component[i]] > 1 ||
                    edges[i][0] == (int)i || edges[i][1] == (int)i;
        to_hot[i] = graph[i]->block.optimized ||
                    hot_executions(graph[i], epoch, now) >= LATX_HOT_SUPPORT_COUNT ||
                    (!cyclic[i] && hot_heat(graph[i], epoch) >=
                                      policy->min_heat_ns);
        if (graph[i]->block.returns &&
            graph[i]->block.instructions <= LATX_HOT_RETURN_INSNS) {
            tail_blocks[i] = 1;
            tail_insns[i] = graph[i]->block.instructions;
        }
    }
    /* Preserve graph order inside each SCC without rescanning every unrelated
     * graph node for each successor loop. Tarjan component IDs are dense. */
    int component_first[LATX_HOT_GRAPH], component_next[LATX_HOT_GRAPH];
    for (unsigned i = 0; i < components.count; i++) component_first[i] = -1;
    for (unsigned i = count; i-- > 0;) {
        unsigned component = components.component[i];
        component_next[i] = component_first[component];
        component_first[component] = i;
    }
    hot_reverse_reach(&reverse, to_hot, cyclic, count);
    do {
        changed = false;
        for (unsigned i = 0; i < count; i++) {
            if (tail_blocks[i] || cyclic[i] || graph[i]->block.call) continue;
            unsigned blocks = 1, insns = graph[i]->block.instructions;
            bool complete = false;
            for (unsigned j = 0; j < 2; j++) {
                if (!graph[i]->block.links[j]) continue;
                int k = edges[i][j];
                if (k < 0 || !tail_blocks[k] ||
                    (graph[i]->block.pc >> LATX_HOT_PAGE_BITS) !=
                    (graph[k]->block.pc >> LATX_HOT_PAGE_BITS)) {
                    complete = false;
                    break;
                }
                complete = true;
                blocks += tail_blocks[k];
                insns += tail_insns[k];
            }
            /* Small live leaf epilogues complete a hot path's native RET.
             * They cannot absorb a cold loop, CALL, missing or remote tail. */
            if (complete && blocks <= LATX_HOT_RETURN_BLOCKS &&
                insns <= LATX_HOT_RETURN_INSNS) {
                tail_blocks[i] = blocks;
                tail_insns[i] = insns;
                changed = true;
            }
        }
    } while (changed);
    do {
        changed = false;
        for (unsigned i = 0; i < count; i++) {
            if (!joined[i]) continue;
            for (unsigned j = 0; j < 2; j++) {
                int k = edges[i][j];
                if (k < 0 || joined[k] ||
                    (!to_hot[k] && !tail_blocks[k])) continue;
                if (!seed->block.optimized && graph[k]->block.optimized &&
                    (!join_old_loop ||
                     hot_executions(seed, epoch, now) < LATX_HOT_EXEC_COUNT ||
                     graph[k]->block.executions < LATX_HOT_SUPPORT_COUNT)) {
                    continue;
                }
                if (cyclic[k]) {
                    /* Frequency proves a whole successor loop even without
                     * individual timer hits. Already optimized members keep
                     * their prior admission proof. Owner closure below retains
                     * every old member; no caller can steal a partial loop. */
                    unsigned blocks = 0, insns = 0;
                    bool frequent = true;
                    for (int m = component_first[components.component[k]];
                         m >= 0; m = component_next[m]) {
                        if (joined[m]) continue;
                        frequent &= graph[m]->block.optimized ||
                            hot_executions(graph[m], epoch, now) >= LATX_HOT_SUPPORT_COUNT;
                        blocks++;
                        insns += graph[m]->block.instructions;
                    }
                    if (!frequent || c->count + blocks > LATX_HOT_MEMBERS ||
                        c->instructions + insns > LATX_HOT_MAX_INSNS) continue;
                    for (int m = component_first[components.component[k]];
                         m >= 0; m = component_next[m]) {
                        if (!joined[m]) {
                            add_member(c, graph[m], epoch, now);
                            joined[m] = changed = true;
                        }
                    }
                } else if (c->count < LATX_HOT_MEMBERS &&
                           c->instructions + graph[k]->block.instructions <=
                               LATX_HOT_MAX_INSNS) {
                    add_member(c, graph[k], epoch, now);
                    joined[k] = changed = true;
                }
            }
        }
    } while (changed);

    /* Invalidating one old hot-TU member removes its entire owner. Retain
     * every previously admitted member; reject incomplete/truncated owners. */
    for (unsigned i = 0; i < c->count; i++) {
        for (unsigned j = 0; j < 2; j++) {
            LatxHotKey key = c->blocks[i].key;
            key.token = c->blocks[i].owner_links[j];
            if (!key.token || has_member(c, key)) {
                continue;
            }
            const LatxHotEntry *member = hot_find(table, key);
            if (!member || !member->block.eligible ||
                !member->block.optimized ||
                member->block.flags != seed->block.flags ||
                member->block.cflags != seed->block.cflags ||
                member->block.cs_base != seed->block.cs_base ||
                c->count == LATX_HOT_MEMBERS ||
                c->instructions + member->block.instructions >
                    LATX_HOT_MAX_INSNS) {
                c->reason = LATX_HOT_INELIGIBLE;
                return old_reachable;
            }
            add_member(c, member, epoch, now);
        }
    }

    bool new_member = false, multiple_owners = false;
    for (unsigned i = 0; i < c->count; i++) {
        new_member |= !c->blocks[i].optimized;
        multiple_owners |= c->blocks[i].optimized && c->blocks[i].owner &&
                           c->blocks[i].owner != seed->block.owner;
    }
    /* Separately admitted native regions may coalesce once their complete
     * owners fit. A single unchanged owner must never compile again. */
    if (!new_member && !multiple_owners) {
        c->reason = LATX_HOT_CURRENT;
        return old_reachable;
    }

    if (c->heat_ns < policy->min_heat_ns &&
        c->executions < LATX_HOT_EXEC_COUNT) {
        c->reason = LATX_HOT_COLD;
        return old_reachable;
    }
    c->saved_ns = c->heat_ns * policy->gain_permille / 1000;
    /* Initial frequency model: 100 ns saved per observed invocation.
     * Time and frequency evidence are alternatives, not double-counted. */
    if (c->executions * LATX_HOT_EXEC_GAIN_NS > c->saved_ns) {
        c->saved_ns = c->executions * LATX_HOT_EXEC_GAIN_NS;
    }
    compile_ns = policy->compile_fixed_ns +
                 (uint64_t)c->instructions * policy->compile_ns_per_insn;
    c->compile_ns = compile_ns > UINT32_MAX ? UINT32_MAX : compile_ns;
    c->reason = c->saved_ns > c->compile_ns ? LATX_HOT_SELECT :
                                             LATX_HOT_UNPROFITABLE;
    return old_reachable;
}

/* A new hot branch may close a loop through an existing TU before any
 * timer sample lands on the old owner. Coalesce that complete loop now;
 * incomplete or oversized owners must not prevent standalone promotion. */
static void build_candidate(const LatxHotTable *table, const LatxHotEntry *seed,
                            uint64_t epoch, const LatxHotPolicy *policy,
                            LatxHotCandidate *c)
{
    bool old_reachable = build_candidate_inner(table, seed, epoch, policy,
                                               c, true);
    /* Both policies are identical without an optimized node in the graph.
     * Reuse that rejection instead of rebuilding the same cold region. */
    if (!seed->block.optimized && c->reason != LATX_HOT_SELECT && old_reachable) {
        build_candidate_inner(table, seed, epoch, policy, c, false);
    }

    /*
     * Check PC uniqueness for owner-local recipes before exclusive admission.
     */
    if (c->reason == LATX_HOT_SELECT) {
        for (unsigned i = 0; i < c->count; i++) {
            if (c->blocks[i].owner_local) {
                if (!latx_hot_member_pcs_unique(c->blocks, c->count)) {
                    c->reason = LATX_HOT_INELIGIBLE;
                }
                break;
            }
        }
    }
}

bool latx_hot_candidate(const LatxHotTable *table, LatxHotKey key,
                         uint64_t epoch, const LatxHotPolicy *policy,
                         LatxHotCandidate *candidate)
{
    const LatxHotEntry *entry = hot_find(table, key);
    if (!entry || !entry->block.eligible || !entry->block.instructions ||
        key.generation != table->generation) {
        memset(candidate, 0, sizeof(*candidate));
        return false;
    }
    /* The builder initializes every scalar and the complete valid member
     * prefix. Do not clear unused capacity on each fast counter attempt. */
    build_candidate(table, entry, epoch, policy, candidate);
    return candidate->reason == LATX_HOT_SELECT &&
           candidate->compile_ns <= policy->budget_ns;
}

static int candidate_order(const void *ap, const void *bp)
{
    const LatxHotCandidate *a = *(const LatxHotCandidate *const *)ap;
    const LatxHotCandidate *b = *(const LatxHotCandidate *const *)bp;
    __uint128_t a_ratio = (__uint128_t)a->saved_ns * b->compile_ns;
    __uint128_t b_ratio = (__uint128_t)b->saved_ns * a->compile_ns;
    int cmp = (b_ratio > a_ratio) - (b_ratio < a_ratio);

    if (!cmp) {
        cmp = cmp_u64(b->heat_ns, a->heat_ns);
    }
    return cmp ? cmp : block_order(&a->seed, &b->seed);
}

static bool overlaps(const LatxHotResult *result, const LatxHotCandidate *c)
{
    for (unsigned i = 0; i < result->reasons[LATX_HOT_SELECT]; i++) {
        for (unsigned j = 0; j < c->count; j++) {
            if (has_member(&result->selected[i], c->members[j])) {
                return true;
            }
        }
    }
    return false;
}

/* Payload beyond count is intentionally unpublished. Copying full capacity
 * evicts useful profiler/code-cache data for small selected/rejected regions. */
static void hot_copy_candidate(LatxHotCandidate *dst,
                                const LatxHotCandidate *src)
{
    dst->seed = src->seed;
    dst->heat_ns = src->heat_ns;
    dst->saved_ns = src->saved_ns;
    dst->executions = src->executions;
    dst->compile_ns = src->compile_ns;
    dst->instructions = src->instructions;
    dst->count = src->count;
    dst->reason = src->reason;
    memcpy(dst->members, src->members, src->count * sizeof(src->members[0]));
    memcpy(dst->member_pc, src->member_pc,
           src->count * sizeof(src->member_pc[0]));
    memcpy(dst->blocks, src->blocks, src->count * sizeof(src->blocks[0]));
}

void latx_hot_select(const LatxHotTable *table, uint64_t epoch,
                     const LatxHotPolicy *policy, LatxHotScratch *scratch,
                     LatxHotResult *result)
{
    const LatxHotEntry *seeds[LATX_HOT_SEEDS];
    LatxHotCandidate *candidates = scratch->candidates;
    LatxHotCandidate *order[LATX_HOT_SEEDS];
    unsigned populations[2] = { 0 }, n = 0, rejected = 0;

    /* Counts delimit the valid payload. Timer selection must not clear
     * megabytes of unused recipe storage on every tick. */
    memset(result->reasons, 0, sizeof(result->reasons));
    result->spent_ns = 0;
    for (unsigned i = 0; i < LATX_HOT_REJECTED; i++) {
        result->rejected[i].count = 0;
    }
    /* Metadata-only nodes can outnumber measured seeds by orders of magnitude.
     * Scan the dense observed-entry index; replacement and invalidation remove
     * slots in O(1), and graph snapshots never activate unmeasured metadata. */
    for (unsigned i = 0; i < table->active_count; i++) {
        uint32_t index = table->active[i];
        const LatxHotEntry *e =
            &table->entries[index / LATX_HOT_WAYS][index % LATX_HOT_WAYS];
        uint64_t rank_heat = hot_rank(e, epoch, table->now_ns);
        unsigned kind = e->block.optimized;
        unsigned cap = kind ? LATX_HOT_SEEDS / 4 : LATX_HOT_SEEDS * 3 / 4;
        unsigned offset = kind ? LATX_HOT_SEEDS * 3 / 4 : 0;
        unsigned p = populations[kind];
        const LatxHotEntry **group = seeds + offset;

        if (!rank_heat || e->block.key.generation != table->generation) {
            continue;
        }
        /* Frequency proof from a completed phase must not crowd out
         * currently executing code or fill admissions with dead tasks. */
        if (!hot_recent(table->now_ns, e->observed_ns)) {
            result->reasons[LATX_HOT_COLD]++;
            continue;
        }
        /* Rejected cold/unsupported seeds cannot crowd out hot ones. */
        if (!e->block.eligible ||
            !e->block.instructions ||
            e->block.instructions > LATX_HOT_MAX_INSNS) {
            result->reasons[LATX_HOT_INELIGIBLE]++;
            continue;
        }
        while (p) {
            uint64_t previous = hot_rank(group[p - 1], epoch, table->now_ns);
            if (rank_heat < previous || (rank_heat == previous &&
                block_order(&e->block, &group[p - 1]->block) >= 0)) break;
            p--;
        }
        if (p < cap) {
            if (populations[kind] < cap) {
                populations[kind]++;
            } else {
                result->reasons[LATX_HOT_LIMIT]++;
            }
            memmove(&group[p + 1], &group[p],
                    (populations[kind] - p - 1) * sizeof(group[0]));
            group[p] = e;
        } else {
            result->reasons[LATX_HOT_LIMIT]++;
        }
    }

    /* Keep room for new hot code even when old optimized entries dominate
     * the sample distribution. Old owners may grow in their own seed quota. */
    memmove(seeds + populations[0], seeds + LATX_HOT_SEEDS * 3 / 4,
            populations[1] * sizeof(seeds[0]));
    unsigned seed_count = populations[0] + populations[1];
    for (unsigned i = 0; i < seed_count; i++) {
        bool covered = false;
        for (unsigned j = 0; j < n; j++) {
            if (candidates[j].reason == LATX_HOT_SELECT &&
                has_member(&candidates[j], seeds[i]->block.key)) {
                covered = true;
                break;
            }
        }
        if (covered) {
            result->reasons[LATX_HOT_OVERLAP]++;
            continue;
        }
        order[n] = &candidates[n];
        build_candidate(table, seeds[i], epoch, policy, order[n]);
        n++;
    }
    /* Sort references, not fixed-capacity recipes. The rank and tie breaks
     * are unchanged, including selection overlap and budget accounting. */
    qsort(order, n, sizeof(order[0]), candidate_order);
    for (unsigned i = 0; i < n; i++) {
        LatxHotCandidate *c = order[i];
        unsigned selected = result->reasons[LATX_HOT_SELECT];

        if (c->reason == LATX_HOT_SELECT) {
            if (overlaps(result, c)) {
                c->reason = LATX_HOT_OVERLAP;
            } else if (c->compile_ns > policy->budget_ns - result->spent_ns) {
                c->reason = LATX_HOT_BUDGET;
            } else if (selected == LATX_HOT_SELECTED) {
                c->reason = LATX_HOT_LIMIT;
            } else {
                hot_copy_candidate(&result->selected[selected], c);
                result->spent_ns += c->compile_ns;
            }
        }
        if (c->reason != LATX_HOT_SELECT && c->reason != LATX_HOT_CURRENT &&
            rejected < LATX_HOT_REJECTED) {
            hot_copy_candidate(&result->rejected[rejected++], c);
        }
        result->reasons[c->reason]++;
    }
}

const char *latx_hot_reason_name(LatxHotReason reason)
{
    static const char *const names[] = {
        "selected", "cold", "ineligible", "unprofitable", "overlap",
        "budget", "limit", "current",
    };

    return names[reason];
}
