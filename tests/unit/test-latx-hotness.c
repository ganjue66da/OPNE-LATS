/* SPDX-License-Identifier: GPL-2.0-or-later */
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "latx-hotness.h"

static LatxHotTable table;
static LatxHotResult result;
static LatxHotScratch scratch;
static const LatxHotPolicy policy = LATX_HOT_POLICY_DEFAULT;

static LatxHotBlock block(uintptr_t token, unsigned instructions)
{
    return (LatxHotBlock) {
        .key = { token, 0x1000, table.generation },
        .pc = token * 16,
        .phys_pc = token * 16,
        .instructions = instructions,
        .eligible = true,
    };
}

static void observe(LatxHotBlock *b, unsigned samples, uint64_t epoch)
{
    for (unsigned i = 0; i < samples; i++) {
        latx_hot_observe(&table, b, epoch);
    }
}

static void select_at(uint64_t epoch)
{
    latx_hot_select(&table, epoch, &policy, &scratch, &result);
}

static bool selected(uintptr_t token)
{
    for (unsigned i = 0; i < result.reasons[LATX_HOT_SELECT]; i++) {
        if (result.selected[i].seed.key.token == token) {
            return true;
        }
    }
    return false;
}

static void test_heat_and_phase(void)
{
    LatxHotBlock hot = block(1, 10), cold = block(2, 1);

    latx_hot_reset(&table);
    hot.key.generation = cold.key.generation = table.generation;
    observe(&hot, 8, 0);
    observe(&cold, 1, 0);
    select_at(0);
    assert(selected(1) && !selected(2));
    assert(result.reasons[LATX_HOT_COLD] == 1);
    assert(result.selected[0].heat_ns == 8 * LATX_HOT_SAMPLE_NS);
    select_at(2);
    assert(!result.reasons[LATX_HOT_SELECT]);
    observe(&cold, 10, 2);
    select_at(2);
    assert(selected(2) && !selected(1));
    select_at(1000);
    assert(!result.reasons[LATX_HOT_SELECT]);
}

static void test_identity_and_reset(void)
{
    latx_hot_reset(&table);
    LatxHotBlock a = block(4, 10), b = a;
    b.key.cr3 = 0x2000;
    observe(&a, 8, 0);
    observe(&b, 7, 0);
    select_at(0);
    assert(result.reasons[LATX_HOT_SELECT] == 2);
    assert(result.selected[0].seed.key.cr3 == 0x1000);
    assert(latx_hot_forget(&table, a.key.token) == 2);
    select_at(0);
    assert(!result.reasons[LATX_HOT_SELECT]);
    observe(&a, 8, 0);
    latx_hot_reset(&table);
    observe(&a, 8, 0); /* Stale observations cannot survive reuse. */
    select_at(0);
    assert(!result.reasons[LATX_HOT_SELECT]);
    a.key.generation = table.generation;
    observe(&a, 8, 0);
    select_at(0);
    assert(selected(a.key.token));
}

static void test_regions(void)
{
    latx_hot_reset(&table);
    LatxHotBlock a = block(8, 10), b = block(9, 20), c = block(10, 30);
    a.links[0] = b.key.token;
    b.links[0] = a.key.token;
    b.links[1] = c.key.token;
    observe(&a, 8, 0);
    observe(&b, 7, 0);
    observe(&c, 6, 0);
    select_at(0);
    assert(result.selected[0].count == 3);
    assert(result.selected[0].instructions == 60);
    assert(result.selected[0].heat_ns == 21 * LATX_HOT_SAMPLE_NS);
    assert(result.reasons[LATX_HOT_SELECT] == 1);
    assert(result.reasons[LATX_HOT_OVERLAP] == 2);
    assert(latx_hot_forget(&table, b.key.token) == 1);
    select_at(0);
    assert(result.selected[0].count == 1);
    assert(result.reasons[LATX_HOT_SELECT] == 2);

    /* A PC match does not imply compatible address-space or flags. */
    b.key.cr3++;
    observe(&b, 7, 0);
    select_at(0);
    assert(result.selected[0].count == 1);
    b.key.cr3 = a.key.cr3;
    b.flags = 1;
    observe(&b, 7, 0);
    select_at(0);
    for (unsigned i = 0; i < result.reasons[LATX_HOT_SELECT]; i++) {
        assert(result.selected[i].count == 1);
    }
}

static void test_loop_membership(void)
{
    latx_hot_reset(&table);
    LatxHotBlock a = block(100, 5), b = block(101, 7), cold = block(102, 9);
    a.links[0] = b.key.token;
    a.links[1] = cold.key.token;
    b.links[0] = a.key.token;
    observe(&a, 8, 0);
    latx_hot_track(&table, &b, 0);
    latx_hot_track(&table, &cold, 0);
    select_at(0);
    assert(result.reasons[LATX_HOT_SELECT] == 1);
    assert(result.selected[0].count == 2);
    assert(result.selected[0].instructions == 12);
    assert(result.selected[0].heat_ns == 8 * LATX_HOT_SAMPLE_NS);
    assert(result.selected[0].blocks[1].key.token == b.key.token);
    assert(result.selected[0].blocks[1].instructions == 7);
    assert(result.selected[0].members[1].token != cold.key.token);
    /* Removing the return edge removes membership; metadata alone is cold. */
    b.links[0] = 0;
    latx_hot_track(&table, &b, 0);
    select_at(0);
    assert(result.selected[0].count == 1);
}

/* A hot caller must not steal a sampled callee from its unsampled loop. */
static void test_independent_loops(void)
{
    latx_hot_reset(&table);
    LatxHotBlock caller = block(200, 1), loop[24];
    caller.links[0] = 201;
    observe(&caller, 40, 0);
    for (unsigned i = 0; i < 24; i++) {
        loop[i] = block(201 + i, 2);
        loop[i].links[0] = 201 + (i + 1) % 24;
        if (i == 0) {
            observe(&loop[i], 8, 0);
        } else {
            latx_hot_track(&table, &loop[i], 0);
        }
    }
    select_at(0);
    assert(result.reasons[LATX_HOT_SELECT] == 2);
    assert(result.selected[0].seed.key.token == caller.key.token);
    assert(result.selected[0].count == 1);
    assert(result.selected[1].count == 24);
    assert(result.selected[1].instructions == 48);
}

static void test_limits(void)
{
    LatxHotPolicy roomy = policy;
    roomy.budget_ns = UINT32_MAX;
    roomy.gain_permille = 1000;
    latx_hot_reset(&table);
    for (unsigned i = 1; i <= LATX_HOT_MEMBERS + 2; i++) {
        LatxHotBlock b = block(i, 1);
        b.links[0] = i < LATX_HOT_MEMBERS + 2 ? i + 1 : 1;
        observe(&b, 8, 0);
    }
    latx_hot_select(&table, 0, &roomy, &scratch, &result);
    assert(result.reasons[LATX_HOT_SELECT]);
    assert(result.selected[0].count == LATX_HOT_MEMBERS);
    assert(result.selected[0].instructions == LATX_HOT_MEMBERS);
    latx_hot_reset(&table);
    for (unsigned i = 1; i <= 32; i++) {
        LatxHotBlock b = block(i, LATX_HOT_MAX_INSNS / 16);
        b.links[0] = i < 32 ? i + 1 : 1;
        observe(&b, 8, 0);
    }
    latx_hot_select(&table, 0, &roomy, &scratch, &result);
    assert(result.reasons[LATX_HOT_SELECT]);
    assert(result.selected[0].count == 16);
    assert(result.selected[0].instructions == LATX_HOT_MAX_INSNS);
    for (unsigned i = 0; i < result.reasons[LATX_HOT_SELECT]; i++) {
        assert(result.selected[i].count <= LATX_HOT_MEMBERS);
        assert(result.selected[i].instructions <= LATX_HOT_MAX_INSNS);
    }
}

static void test_budget_reservations(void)
{
    LatxHotBudget b = { 0 };
    assert(!latx_hot_budget_reserve(&b, 0, 0, 1));
    assert(!latx_hot_budget_reserve(&b, 0, 0, 0));
    assert(b.spent_ns == 0);
    assert(latx_hot_budget_reserve(&b, 0, 100, 60));
    assert(!latx_hot_budget_reserve(&b, 0, 100, 41));
    assert(b.spent_ns == 60);
    latx_hot_budget_cancel(&b, 0, 60);
    assert(b.spent_ns == 0);
    assert(latx_hot_budget_reserve(&b, 0, 100, 60));
    latx_hot_budget_settle(&b, 0, 0, 60, 120);
    assert(b.spent_ns == 120);
    assert(!latx_hot_budget_reserve(&b, 0, 100, 1));
    assert(latx_hot_budget_reserve(&b, LATX_HOT_WINDOW_NS, 100, 80));
    latx_hot_budget_cancel(&b, 0, 60); /* An old reservation cannot underflow. */
    assert(b.spent_ns == 80);
    latx_hot_budget_settle(&b, LATX_HOT_WINDOW_NS, 0, 60, 30);
    assert(b.spent_ns == 110); /* Cross-window work is charged on completion. */
    assert(!latx_hot_budget_reserve(&b, LATX_HOT_WINDOW_NS, 100, 1));
    assert(latx_hot_budget_reserve(&b, 2ULL * LATX_HOT_WINDOW_NS, 100, 80));
    latx_hot_budget_settle(&b, 2ULL * LATX_HOT_WINDOW_NS, 2, 80, 20);
    assert(b.spent_ns == 20);
    assert(latx_hot_budget_reserve(&b, 2ULL * LATX_HOT_WINDOW_NS, 100, 80));
}

static void test_frequent_successor_regions(void)
{
    latx_hot_reset(&table);
    LatxHotBlock root = block(4000, 4), a = block(4001, 3);
    LatxHotBlock b = block(4002, 5), cold = block(4003, 1);
    root.links[0] = a.key.token;
    a.links[0] = b.key.token;
    b.links[0] = a.key.token;
    b.links[1] = cold.key.token;
    a.executions = b.executions = LATX_HOT_SUPPORT_COUNT;
    cold.executions = LATX_HOT_SUPPORT_COUNT - 1;
    observe(&root, 8, 0);
    latx_hot_track(&table, &a, 0);
    latx_hot_track(&table, &b, 0);
    latx_hot_track(&table, &cold, 0);
    select_at(0);
    assert(result.reasons[LATX_HOT_SELECT] == 1);
    assert(result.selected[0].count == 1); /* Metadata is not frequency. */
    latx_hot_observe_counter(&table, &a, 0);
    select_at(0);
    assert(result.selected[0].count == 1); /* Whole successor loop or none. */
    latx_hot_observe_counter(&table, &b, 0);
    select_at(0);
    assert(result.reasons[LATX_HOT_SELECT] == 1);
    assert(result.selected[0].count == 3);
    assert(result.selected[0].instructions == 12);
    assert(result.selected[0].heat_ns == 8 * LATX_HOT_SAMPLE_NS);
    assert(result.selected[0].executions == 2 * LATX_HOT_SUPPORT_COUNT);
    table.now_ns += LATX_HOT_RECENT_NS + 1;
    observe(&root, 1, 0);
    latx_hot_observe_counter(&table, &a, 0);
    latx_hot_observe_counter(&table, &b, 0);
    select_at(0);
    assert(result.selected[0].count == 1); /* Live links, expired evidence. */
    table.now_ns = 0;
}

static void test_cost_budget_and_order(void)
{
    latx_hot_reset(&table);
    LatxHotBlock a = block(1, 100), b = block(2, 1);
    LatxHotPolicy tiny = policy;
    observe(&a, 10, 0);
    observe(&b, 4, 0);
    tiny.budget_ns = 60000;
    latx_hot_select(&table, 0, &tiny, &scratch, &result);
    assert(selected(2) && !selected(1));
    assert(result.reasons[LATX_HOT_BUDGET] == 1);
    tiny.gain_permille = 0;
    latx_hot_select(&table, 0, &tiny, &scratch, &result);
    assert(result.reasons[LATX_HOT_UNPROFITABLE] == 2);
    tiny = policy;
    tiny.compile_ns_per_insn = UINT32_MAX;
    latx_hot_select(&table, 0, &tiny, &scratch, &result);
    assert(result.rejected[0].compile_ns == UINT32_MAX);
    assert(result.reasons[LATX_HOT_UNPROFITABLE] == 2);

    latx_hot_reset(&table);
    /* Insert ties backwards; ranking must not depend on insertion order. */
    for (unsigned i = 40; i; i--) {
        LatxHotBlock c = block(i, 1);
        observe(&c, 8, 0);
    }
    select_at(0);
    assert(result.reasons[LATX_HOT_SELECT] == LATX_HOT_SELECTED);
    for (unsigned i = 0; i < LATX_HOT_SELECTED; i++) {
        assert(result.selected[i].seed.key.token == i + 1);
    }
    assert(result.reasons[LATX_HOT_LIMIT] == 40 - LATX_HOT_SELECTED);
}

static void test_overlap_output_and_ineligible(void)
{
    latx_hot_reset(&table);
    for (unsigned i = 1; i <= 10; i++) {
        LatxHotBlock b = block(i, 1);
        b.links[0] = i < 10 ? i + 1 : 1;
        observe(&b, 8, 0);
    }
    LatxHotBlock independent = block(100, 2), ineligible = block(101, 1);
    observe(&independent, 6, 0);
    ineligible.eligible = false;
    observe(&ineligible, 100, 0);
    select_at(0);
    assert(result.reasons[LATX_HOT_SELECT] == 2);
    assert(result.reasons[LATX_HOT_OVERLAP] == 9);
    assert(result.reasons[LATX_HOT_INELIGIBLE] == 1);
    assert(selected(100));
}

static void test_bounds_and_saturation(void)
{
    latx_hot_reset(&table);
    for (unsigned i = 1; i < LATX_HOT_SETS * LATX_HOT_WAYS * 6; i++) {
        LatxHotBlock b = block(i, 1);
        observe(&b, 3, 0);
    }
    unsigned occupied = 0;
    for (unsigned i = 0; i < LATX_HOT_SETS; i++) {
        for (unsigned j = 0; j < LATX_HOT_WAYS; j++) {
            LatxHotEntry *entry = &table.entries[i][j];
            if (entry->block.key.token) {
                occupied++;
                entry->heat_ns = LATX_HOT_MAX_NS;
                LatxHotBlock b = entry->block;
                observe(&b, 1, 0);
                assert(entry->heat_ns == LATX_HOT_MAX_NS);
            }
        }
    }
    assert(occupied == LATX_HOT_SETS * LATX_HOT_WAYS);
    select_at(0);
    assert(result.reasons[LATX_HOT_SELECT] == LATX_HOT_SELECTED);
    assert(result.spent_ns <= policy.budget_ns);
}

/* Extending a loop must preserve the complete old optimized owner. */
static void test_optimized_growth(void)
{
    latx_hot_reset(&table);
    LatxHotBlock fresh = block(400, 5), old = block(401, 7);
    LatxHotBlock sibling = block(402, 9), cold = block(403, 3);
    fresh.links[0] = old.key.token;
    old.links[0] = fresh.key.token;
    old.optimized = sibling.optimized = true;
    old.owner_links[1] = sibling.key.token;
    sibling.owner_links[0] = old.key.token;
    sibling.links[0] = cold.key.token;
    observe(&fresh, 8, 0);
    observe(&old, 100, 0); /* Owner heat also participates in growth ranking. */
    latx_hot_track(&table, &cold, 0);
    select_at(0);
    /* New code can optimize independently without invalidating an incomplete
     * old owner. Growing that old owner still requires its whole closure. */
    assert(result.reasons[LATX_HOT_SELECT] == 1);
    assert(result.selected[0].seed.key.token == fresh.key.token);
    assert(result.selected[0].count == 1);
    latx_hot_track(&table, &sibling, 0);
    select_at(0);
    assert(result.reasons[LATX_HOT_SELECT] == 1);
    assert(result.selected[0].seed.key.token == fresh.key.token);
    assert(result.selected[0].count == 3);
    assert(result.selected[0].instructions == 21);
    for (unsigned i = 0; i < result.selected[0].count; i++) {
        assert(result.selected[0].members[i].token != cold.key.token);
    }
    /* A new caller can keep an existing independent optimized loop intact. */
    old.links[0] = sibling.key.token;
    sibling.links[1] = old.key.token;
    latx_hot_track(&table, &old, 0);
    latx_hot_track(&table, &sibling, 0);
    select_at(0);
    assert(result.reasons[LATX_HOT_SELECT] == 1);
    assert(result.selected[0].count == 1);
    assert(result.selected[0].seed.key.token == fresh.key.token);
    /* An owner/context mismatch cannot be admitted by closure. */
    sibling.flags++;
    latx_hot_track(&table, &sibling, 0);
    select_at(0);
    assert(result.reasons[LATX_HOT_SELECT] == 1);
    assert(result.selected[0].count == 1);
    assert(result.selected[0].seed.key.token == fresh.key.token);
    sibling.flags = old.flags;
    sibling.instructions = LATX_HOT_MAX_INSNS;
    latx_hot_track(&table, &sibling, 0);
    select_at(0);
    assert(result.reasons[LATX_HOT_SELECT] == 1);
    assert(result.selected[0].count == 1);
    assert(result.selected[0].seed.key.token == fresh.key.token);
    latx_hot_forget(&table, fresh.key.token);
    select_at(0);
    assert(!result.reasons[LATX_HOT_SELECT]); /* No endless TU recompiles. */
}

static void test_owner_local_pc_alias(void)
{
    latx_hot_reset(&table);
    LatxHotBlock a = block(490, 4), b = block(491, 4);
    LatxHotCandidate *candidate = &scratch.candidates[0];

    a.optimized = b.optimized = true;
    b.owner_local = true;
    a.owner = 1;
    b.owner = 2;
    b.pc = a.pc;
    b.phys_pc = a.phys_pc;
    a.links[0] = b.key.token;
    b.links[0] = a.key.token;
    observe(&a, 8, 0);
    observe(&b, 8, 0);

    assert(!latx_hot_candidate(&table, a.key, 0, &policy, candidate));
    assert(candidate->reason == LATX_HOT_INELIGIBLE);
    select_at(0);
    assert(!result.reasons[LATX_HOT_SELECT]);

    /* A different live member with a distinct PC forms a valid region. */
    assert(latx_hot_forget(&table, b.key.token) == 1);
    b.key.token++;
    b.pc += 16;
    b.phys_pc += 16;
    a.links[0] = b.key.token;
    latx_hot_track(&table, &a, 0);
    observe(&b, 8, 0);
    assert(latx_hot_candidate(&table, a.key, 0, &policy, candidate));
    assert(candidate->count == 2);
    select_at(0);
    assert(result.reasons[LATX_HOT_SELECT] == 1);
    assert(result.selected[0].count == 2);
}

/* An already optimized entry may grow forward to a newly hot path. */
static void test_optimized_reseed(void)
{
    latx_hot_reset(&table);
    LatxHotBlock old = block(500, 3), sibling = block(501, 2);
    LatxHotBlock fresh = block(502, 4);
    old.optimized = sibling.optimized = true;
    old.owner_links[1] = sibling.key.token;
    sibling.owner_links[0] = old.key.token;
    old.links[0] = fresh.key.token;
    observe(&old, 40, 0);
    observe(&fresh, 4, 0);
    latx_hot_track(&table, &sibling, 0);
    select_at(0);
    assert(result.reasons[LATX_HOT_SELECT] == 1);
    assert(result.selected[0].seed.key.token == old.key.token);
    assert(result.selected[0].count == 3);
    assert(result.selected[0].instructions == 9);
    fresh.optimized = true;
    latx_hot_track(&table, &fresh, 0);
    select_at(0);
    assert(!result.reasons[LATX_HOT_SELECT]);
}

static void test_hot_bridge_and_return_tail(void)
{
    latx_hot_reset(&table);
    LatxHotBlock entry = block(600, 2), bridge = block(601, 3);
    LatxHotBlock anchor = block(602, 4), ret = block(603, 2);
    LatxHotBlock cold = block(604, 1);
    entry.links[0] = bridge.key.token;
    entry.links[1] = cold.key.token;
    bridge.links[0] = anchor.key.token;
    anchor.links[0] = ret.key.token;
    observe(&entry, 40, 0);
    observe(&anchor, 4, 0);
    latx_hot_track(&table, &bridge, 0);
    latx_hot_track(&table, &ret, 0);
    latx_hot_track(&table, &cold, 0);
    select_at(0);
    assert(result.reasons[LATX_HOT_SELECT] == 1);
    assert(result.selected[0].count == 3);
    assert(result.selected[0].instructions == 9);
    ret.returns = true;
    latx_hot_track(&table, &ret, 0);
    select_at(0);
    assert(result.selected[0].count == 4);
    assert(result.selected[0].instructions == 11);
    assert(result.selected[0].heat_ns == 44 * LATX_HOT_SAMPLE_NS);
    for (unsigned i = 0; i < result.selected[0].count; i++) {
        assert(result.selected[0].members[i].token != cold.key.token);
    }
}

static void test_return_tail_bounds(void)
{
    latx_hot_reset(&table);
    LatxHotBlock entry = block(700, 2), tail[5];
    for (unsigned i = 0; i < 5; i++) {
        tail[i] = block(701 + i, 2);
        if (i + 1 < 5) tail[i].links[0] = 702 + i;
    }
    entry.links[0] = tail[0].key.token;
    tail[4].returns = true;
    observe(&entry, 40, 0);
    for (unsigned i = 0; i < 5; i++) latx_hot_track(&table, &tail[i], 0);
    select_at(0);
    assert(result.selected[0].count == 1); /* Five-block cold tail. */
    entry.links[0] = tail[1].key.token;
    latx_hot_track(&table, &entry, 0);
    select_at(0);
    assert(result.selected[0].count == 5); /* Four-block return tail. */
    tail[2].call = true;
    latx_hot_track(&table, &tail[2], 0);
    select_at(0);
    assert(result.selected[0].count == 1); /* Never absorb a cold CALL. */
    tail[2].call = false;
    tail[3].pc += 0x1000;
    latx_hot_track(&table, &tail[2], 0);
    latx_hot_track(&table, &tail[3], 0);
    select_at(0);
    assert(result.selected[0].count == 1); /* No cold remote-page tail. */
    tail[3].pc -= 0x1000;
    tail[3].links[1] = 123456;
    latx_hot_track(&table, &tail[3], 0);
    select_at(0);
    assert(result.selected[0].count == 1); /* No incomplete live graph. */
    tail[3].links[1] = 0;
    tail[3].instructions = 33;
    latx_hot_track(&table, &tail[3], 0);
    select_at(0);
    assert(result.selected[0].count == 1); /* Cold instruction cap. */
    entry.links[0] = tail[4].key.token;
    tail[4].instructions = 33;
    latx_hot_track(&table, &entry, 0);
    latx_hot_track(&table, &tail[4], 0);
    select_at(0);
    assert(result.selected[0].count == 1); /* Large RET TB also excluded. */
}

static void test_distributed_loop_and_frequency(void)
{
    latx_hot_reset(&table);
    LatxHotBlock loop[3];
    for (unsigned i = 0; i < 3; i++) {
        loop[i] = block(800 + i, 5);
        loop[i].links[0] = 800 + (i + 1) % 3;
        observe(&loop[i], 1, 0);
    }
    select_at(0);
    assert(result.reasons[LATX_HOT_SELECT] == 1);
    assert(result.selected[0].count == 3);
    assert(result.selected[0].heat_ns == 3 * LATX_HOT_SAMPLE_NS);
    select_at(1);
    assert(!result.reasons[LATX_HOT_SELECT]);
    latx_hot_reset(&table);
    LatxHotBlock frequent = block(810, 10), cold = block(811, 10);
    frequent.executions = LATX_HOT_EXEC_COUNT - 1;
    latx_hot_observe_counter(&table, &frequent, 0);
    latx_hot_track(&table, &cold, 0);
    select_at(0);
    assert(!result.reasons[LATX_HOT_SELECT]);
    frequent.executions++;
    latx_hot_observe_counter(&table, &frequent, 0);
    select_at(0);
    assert(result.reasons[LATX_HOT_SELECT] == 1);
    assert(result.selected[0].seed.key.token == frequent.key.token);
    assert(result.selected[0].heat_ns == 0);
    assert(result.selected[0].executions == LATX_HOT_EXEC_COUNT);
    frequent.eligible = false;
    latx_hot_observe_counter(&table, &frequent, 0);
    select_at(0);
    assert(!result.reasons[LATX_HOT_SELECT]);
}

static void test_frequency_phase_and_coalescing(void)
{
    latx_hot_reset(&table);
    table.now_ns = 1000000000ULL;
    LatxHotBlock hot = block(850, 5);
    hot.executions = LATX_HOT_EXEC_COUNT;
    latx_hot_track(&table, &hot, 1);
    select_at(1);
    assert(!result.reasons[LATX_HOT_SELECT]); /* Metadata is not execution. */
    latx_hot_observe_counter(&table, &hot, 1);
    select_at(1);
    assert(result.reasons[LATX_HOT_SELECT] == 1);
    table.now_ns += LATX_HOT_RECENT_NS + 1;
    latx_hot_track(&table, &hot, 1);
    select_at(1);
    assert(!result.reasons[LATX_HOT_SELECT]);
    latx_hot_observe_counter(&table, &hot, 1);
    select_at(1);
    assert(!result.reasons[LATX_HOT_SELECT]); /* Equal snapshot cannot renew. */
    hot.executions--;
    latx_hot_observe_counter(&table, &hot, 1);
    hot.executions++;
    latx_hot_observe_counter(&table, &hot, 1);
    select_at(1);
    assert(!result.reasons[LATX_HOT_SELECT]); /* Old peer store cannot reset the watermark. */
    hot.executions++;
    latx_hot_observe_counter(&table, &hot, 1);
    select_at(1);
    assert(!result.reasons[LATX_HOT_SELECT]); /* One new entry cannot revive old work. */
    hot.executions += LATX_HOT_EXEC_COUNT;
    latx_hot_observe_counter(&table, &hot, 1);
    select_at(1);
    assert(result.reasons[LATX_HOT_SELECT] == 1);
    select_at(2);
    assert(!result.reasons[LATX_HOT_SELECT]);

    hot.executions = LATX_HOT_EXEC_LIMIT;
    latx_hot_observe_counter(&table, &hot, 1);
    table.now_ns += LATX_HOT_RECENT_NS + 1;
    latx_hot_observe_counter(&table, &hot, 1);
    observe(&hot, 3, 1);
    select_at(1);
    assert(result.reasons[LATX_HOT_SELECT] == 1);
    assert(!result.selected[0].executions); /* Saturated TB can still be sampled. */
    table.now_ns = 0;
    latx_hot_reset(&table);
    LatxHotBlock a = block(860, 5), b = block(861, 5);
    a.optimized = b.optimized = true;
    a.owner = 1; b.owner = 2;
    a.links[0] = b.key.token; b.links[0] = a.key.token;
    a.executions = b.executions = LATX_HOT_EXEC_COUNT;
    latx_hot_observe_counter(&table, &a, 0);
    latx_hot_observe_counter(&table, &b, 0);
    select_at(0);
    assert(result.reasons[LATX_HOT_SELECT] == 1);
    assert(result.selected[0].count == 2);
    a.owner = b.owner = 3;
    latx_hot_track(&table, &a, 0);
    latx_hot_track(&table, &b, 0);
    select_at(0);
    assert(!result.reasons[LATX_HOT_SELECT]); /* Same owner is already current. */
}

static void test_fresh_branch_closes_old_loop(void)
{
    latx_hot_reset(&table);
    LatxHotBlock old = block(900, 3), sibling = block(901, 4);
    LatxHotBlock fresh = block(902, 5);
    old.optimized = sibling.optimized = true;
    old.owner = sibling.owner = 0x123;
    old.owner_links[1] = sibling.key.token;
    sibling.owner_links[0] = old.key.token;
    old.links[0] = fresh.key.token;
    fresh.links[0] = old.key.token;
    latx_hot_track(&table, &old, 0);
    latx_hot_track(&table, &sibling, 0);
    fresh.executions = 4 * LATX_HOT_EXEC_COUNT;
    latx_hot_observe_counter(&table, &fresh, 0);
    assert(latx_hot_candidate(&table, fresh.key, 0, &policy, &result.selected[0]));
    assert(result.selected[0].count == 3);
    assert(result.selected[0].instructions == 12);
    assert(result.selected[0].heat_ns == 0);
    /* Missing owner metadata falls back to a separate small TU. */
    latx_hot_forget(&table, sibling.key.token);
    assert(latx_hot_candidate(&table, fresh.key, 0, &policy, &result.selected[0]));
    assert(result.selected[0].count == 1);
    /* A one-way caller cannot steal an existing independent optimized loop. */
    old.links[0] = sibling.key.token;
    sibling.links[0] = old.key.token;
    latx_hot_track(&table, &old, 0);
    latx_hot_track(&table, &sibling, 0);
    assert(latx_hot_candidate(&table, fresh.key, 0, &policy, &result.selected[0]));
    assert(result.selected[0].count == 1);
    /* Two independently frequency-proven regions can merge without a timer
     * hit on the old owner. Retain its whole SCC and invalidation chain. */
    old.executions = LATX_HOT_SUPPORT_COUNT;
    latx_hot_track(&table, &old, 0);
    assert(latx_hot_candidate(&table, fresh.key, 0, &policy, &result.selected[0]));
    assert(result.selected[0].count == 3);
    latx_hot_forget(&table, sibling.key.token);
    assert(latx_hot_candidate(&table, fresh.key, 0, &policy, &result.selected[0]));
    assert(result.selected[0].count == 1); /* Incomplete old owner stays intact. */
}

static void check_active_index(void)
{
    unsigned measured = 0;
    for (unsigned i = 0; i < LATX_HOT_SETS; i++) {
        for (unsigned j = 0; j < LATX_HOT_WAYS; j++) {
            const LatxHotEntry *e = &table.entries[i][j];
            if (!e->active_slot) continue;
            measured++;
            assert(e->active_slot <= table.active_count);
            assert(table.active[e->active_slot - 1] == i * LATX_HOT_WAYS + j);
            assert(e->block.key.token);
        }
    }
    assert(measured == table.active_count);
}

static void test_active_observations(void)
{
    latx_hot_reset(&table);
    for (unsigned i = 1; i <= 10000; i++) {
        LatxHotBlock b = block(i, 1);
        latx_hot_track(&table, &b, 0);
    }
    assert(!table.active_count); /* Metadata cannot become a measured seed. */
    LatxHotBlock a = block(10001, 1), b = block(10002, 1);
    observe(&a, 8, 0);
    observe(&b, 8, 0);
    assert(table.active_count == 2);
    latx_hot_track(&table, &a, 0);
    assert(table.active_count == 2); /* Metadata refresh retains its slot. */
    check_active_index();
    latx_hot_forget(&table, a.key.token);
    assert(table.active_count == 1); /* Swap removal repairs the moved slot. */
    check_active_index();
    select_at(0);
    assert(result.reasons[LATX_HOT_SELECT] == 1 && selected(b.key.token));
    for (unsigned i = 1; i <= 100000; i++) {
        LatxHotBlock c = block(i, 1);
        latx_hot_observe_counter(&table, &c, 0);
    }
    check_active_index(); /* Includes replacement in a full bounded table. */
    for (unsigned i = 1; i <= 100000; i += 2) {
        latx_hot_forget(&table, i);
    }
    check_active_index();
    latx_hot_reset(&table);
    assert(!table.active_count);
    check_active_index();
}

static void test_graph_index(void)
{
    LatxHotGraphIndex index = {0};
    assert(latx_hot_graph_node(&index, 0, 0) == LATX_HOT_GRAPH);
    for (unsigned i = 0; i < LATX_HOT_GRAPH; i++) {
        uintptr_t token = UINT64_C(0xfe00000000) + (uintptr_t)(i + 1) * 4096;
        assert(latx_hot_graph_node(&index, token, i) == i);
        assert(latx_hot_graph_node(&index, token, i + 1) == i);
    }
    /* A truncated traversal cannot fill or poison the remaining hash slots. */
    for (unsigned i = 0; i < LATX_HOT_GRAPH * 4; i++) {
        assert(latx_hot_graph_node(&index, i + 1, LATX_HOT_GRAPH) ==
               LATX_HOT_GRAPH);
    }
    for (unsigned i = 0; i < LATX_HOT_GRAPH; i++) {
        uintptr_t token = UINT64_C(0xfe00000000) + (uintptr_t)(i + 1) * 4096;
        assert(latx_hot_graph_node(&index, token, LATX_HOT_GRAPH) == i);
    }
}

static void test_first_frequency_attempt(void)
{
    latx_hot_reset(&table);
    LatxHotBlock a = block(0x1101, 3), b = block(0x1102, 3);
    assert(!latx_hot_start_fast(&table, a.key));
    a.executions = LATX_HOT_EXEC_COUNT - 1;
    latx_hot_observe_counter(&table, &a, 0);
    assert(!latx_hot_start_fast(&table, a.key));
    a.executions++;
    latx_hot_observe_counter(&table, &a, 0);
    assert(latx_hot_start_fast(&table, a.key));
    assert(!latx_hot_start_fast(&table, a.key));
    latx_hot_track(&table, &a, 0);
    a.executions *= 2;
    latx_hot_observe_counter(&table, &a, 0);
    observe(&a, 3, 0);
    assert(!latx_hot_start_fast(&table, a.key));
    /* Another region gets its first attempt independently of this one's
     * time throttle, while each live identity gets at most one bypass. */
    b.executions = LATX_HOT_EXEC_COUNT;
    latx_hot_observe_counter(&table, &b, 0);
    assert(latx_hot_start_fast(&table, b.key));
    assert(!latx_hot_start_fast(&table, b.key));
    assert(latx_hot_forget(&table, a.key.token) == 1);
    latx_hot_observe_counter(&table, &a, 0);
    assert(latx_hot_start_fast(&table, a.key));
    a.key.cr3 += 4096;
    latx_hot_observe_counter(&table, &a, 0);
    assert(latx_hot_start_fast(&table, a.key));
    latx_hot_reset(&table);
    assert(!latx_hot_start_fast(&table, a.key));
    a.key.generation = table.generation;
    a.eligible = false;
    latx_hot_observe_counter(&table, &a, 0);
    assert(!latx_hot_start_fast(&table, a.key));
    a.eligible = true;
    a.optimized = true;
    latx_hot_observe_counter(&table, &a, 0);
    assert(!latx_hot_start_fast(&table, a.key));
    a.optimized = false;
    latx_hot_observe_counter(&table, &a, 0);
    assert(latx_hot_start_fast(&table, a.key));
}

int main(void)
{
    test_first_frequency_attempt();
    test_active_observations();
    test_graph_index();
    test_fresh_branch_closes_old_loop();
    test_frequency_phase_and_coalescing();
    test_distributed_loop_and_frequency();
    test_heat_and_phase();
    test_identity_and_reset();
    test_regions();
    test_loop_membership();
    test_independent_loops();
    test_limits();
    test_budget_reservations();
    test_frequent_successor_regions();
    test_cost_budget_and_order();
    test_overlap_output_and_ineligible();
    test_bounds_and_saturation();
    test_optimized_growth();
    test_owner_local_pc_alias();
    test_optimized_reseed();
    test_hot_bridge_and_return_tail();
    test_return_tail_bounds();
    puts("hotness: heat, phases, identity, regions, budgets, "
         "invalidation and bounds OK");
    return 0;
}
