/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef LATX_TIERED_H
#define LATX_TIERED_H

#include "latx-hotness.h"
#include "latx-hot-code.h"
typedef struct LatxsHotMember {
    uint64_t pc, phys_pc, phys_page1, code_hash;
    uint64_t next_pc[2];
    uint16_t size, icount;
    /* Recipe index + 1 of the old split prefix's successor, or zero. */
    uint16_t split_next;
    uint32_t executions;
    bool owner_local;
} LatxsHotMember;

typedef struct LatxsHotRecipe {
    LatxsHotMember members[LATX_HOT_MEMBERS];
    unsigned count, quicktrans_members, aot_hot_members, owner_local_members;
    uint64_t selected_ns, budget_epoch, budget_reservation_ns;
} LatxsHotRecipe;

typedef enum LatxsTierBackend {
    LATXS_TIER_NATIVE_TB,
    LATXS_TIER_QUICKTRANS_TB,
    LATXS_TIER_NATIVE_TU,
    LATXS_TIER_NATIVE_AOT_LAYOUT,
    LATXS_TIER_NATIVE_STATIC_TU,
} LatxsTierBackend;

void latxs_tier_init(void);
void latxs_tier_after_fork(void);
void latxs_tier_select(CPUState *cpu, const LatxHotResult *result,
                       uint32_t budget_ns);
bool latxs_tier_ready(uint64_t now_ns, uint32_t budget_ns);
bool latxs_tier_pending(void);
bool latxs_tier_aot_tb_enabled(void);
bool latxs_tier_aot_tb_pending(void);
void latxs_tier_drain_fast(CPUState *cpu, uint64_t now);
/* Normal LAT cpu_exec loop only: last_tb cleared, RCU/running state active. */
void latxs_tier_run_pending(CPUState *cpu);
void latxs_tier_select_one(CPUState *cpu, const LatxHotCandidate *candidate,
                           uint32_t budget_ns);
bool latxs_tier_take(CPUState *cpu, vaddr pc, uint64_t cs_base,
                     uint32_t flags, uint32_t cflags, LatxsHotRecipe *recipe);
void latxs_tier_invalidate(const TranslationBlock *tb);
void latxs_tier_flush(void);
uint64_t latxs_tier_now(void);
void latxs_tier_record(LatxsTierBackend backend, unsigned members,
                       unsigned insns, unsigned bytes, uint64_t ns);
void latxs_tier_promoted(const TranslationBlock *tb,
                         const LatxsHotRecipe *recipe, uint64_t ns);
/* A cached TU can grow after execution. The profiler still validates its
 * complete owner, including groups initially recorded as cold. */
static inline bool latxs_tier_can_promote(const TranslationBlock *tb)
{
    if (tb->bool_flags & IS_AOT_TB) {
        if (!tb_is_tu(tb)) {
            return latxs_tier_aot_tb_enabled() && !tb_is_lookup_private(tb) &&
                !(tb_cflags(tb) & (CF_INVALID | CF_NO_ACTIVE));
        }
        return latxs_tu_full_tier(tb) &&
            (!tb_is_lookup_private(tb) ||
             !TB_TU_PAGES(tb) || !TB_TU_PAGES(tb)->native);
    }
    return tb_is_tu(tb) == qatomic_read(&tb->tier_hot);
}

/* An optimized TU publishes its sorted invalidation chain before execution. */
static inline TranslationBlock *latxs_tier_owner_member(
        const TranslationBlock *anchor, vaddr pc)
{
    uintptr_t owner = tb_tu_identity(anchor);
    unsigned dir = pc > anchor->pc;
    TranslationBlock *tb = anchor->s_data->next_tb[dir];

    for (unsigned i = 1; tb && i < LATX_HOT_MEMBERS; i++) {
        if (tb_tu_identity(tb) != owner) {
            return NULL;
        }
        if (tb->pc == pc) {
            return tb;
        }
        if ((tb->pc < pc) != dir) {
            return NULL;
        }
        tb = tb->s_data->next_tb[dir];
    }
    return NULL;
}

void latxs_tier_sample(const TranslationBlock *tb, bool timed);
void latxs_tier_report(void);
void latxs_tier_link_bypass(bool source_tu);
void latxs_tier_link(const TranslationBlock *source,
                      const TranslationBlock *target);

#endif
