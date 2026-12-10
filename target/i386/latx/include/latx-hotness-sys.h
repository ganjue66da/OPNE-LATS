/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef LATX_HOTNESS_SYS_H
#define LATX_HOTNESS_SYS_H

#include "cpu.h"

static inline struct LatxHotCPU *latxs_hot_state(CPUState *cpu)
{
    return ((X86CPU *)cpu)->latx_hotness;
}

bool latxs_hot_counter_enabled(void);
extern bool latxs_hot_exact_timing;
uint32_t latxs_hot_counter_quantum(void);
void latxs_hot_init(CPUState *cpu);
void latxs_hot_destroy(CPUState *cpu);
void latxs_hot_enter(CPUState *cpu);
bool latxs_hot_leave(CPUState *cpu);
void latxs_hot_abort(CPUState *cpu);
void latxs_hot_sample(CPUState *cpu, const TranslationBlock *entry,
                      const TranslationBlock *sample, int exit, bool timed);
typedef struct LatxsHotAOTStats {
    uint64_t lookups, hits, skips, lookup_ns, rebuild_ns, aborts;
} LatxsHotAOTStats;

bool latxs_hot_static_tu(CPUState *cpu, uint32_t flags, uint32_t cflags);
bool latxs_hot_aot_begin(CPUState *cpu);
void latxs_hot_aot_lookup_done(CPUState *cpu, bool loaded, bool rebuild);
void latxs_hot_aot_rebuild_done(CPUState *cpu);
void latxs_hot_aot_stats(LatxsHotAOTStats *stats);

void latxs_hot_invalidate(const TranslationBlock *tb);
void latxs_hot_flush(void);
uint64_t latxs_hot_generation(void);

#endif
