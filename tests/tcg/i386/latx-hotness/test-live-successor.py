#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise live CFG recovery using the production TU page descriptor lookup."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[4]
source = (root / 'target/i386/latx/sys-hotness.c').read_text()
start = source.index('typedef struct HotReturnKey {')
production = source[start:source.index('\n#endif', start)]
source = (root / 'include/exec/translation-block.h').read_text()
start = source.index('#define TU_PAGE_DESC_PAGE_BITS')
packing = source[start:source.index('\n#endif', start)]
header = (root / 'include/exec/translation-block.h').read_text()
def extract(text, signature):
    start = text.index(signature)
    return text[start:text.index('\n}', start) + 2] + '\n'


tiered = (root / 'target/i386/latx/include/latx-tiered.h').read_text()
ownership = (extract(header, 'static inline bool tb_is_lookup_private(') +
             extract(header, 'static inline bool latxs_tu_full_tier(') +
             extract(header, 'static inline uintptr_t tb_tu_identity(') +
             extract(tiered, 'static inline TranslationBlock *latxs_tier_owner_member('))
harness = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#define TARGET_PAGE_MASK (~UINT64_C(4095))
#define TARGET_PAGE_SIZE 4096
#define TRANSLATION_UNIT_MAX_PAGES 4
#define MF_MTCC_ID_MASK 0x0f000000
#define MF_MTCC_ID_SHIFT 24
#define CONFIG_SOFTMMU 1
#define LATX_HOT_MEMBERS 16
#define TU_TB_MODE_PRIVATE 6
#define qatomic_read(p) (*(p))
#define tb_page_addr0(tb) ((tb)->phys0)
#define tb_page_addr1(tb) ((tb)->phys1)
#define tb_cflags(tb) ((tb)->cflags)
#define tb_is_tu(tb) ((tb)->tu)
#define TB_TU_PAGES(tb) ((tb)->pages)
typedef uint64_t tb_page_addr_t, vaddr;
typedef struct {
    struct { uint64_t vp_phys_hi, mix; } pages[5];
} TranslationUnitPages;
typedef struct TranslationBlock TranslationBlock;
struct TestTUData {
    TranslationBlock *next_tb[2];
    unsigned tu_tb_mode;
};
struct TranslationBlock {
    uint64_t pc, phys0, phys1, cs_base;
    uint32_t flags, cflags, misc_flags;
    bool tu, tier_hot, tier_aot_cold;
    TranslationUnitPages *pages;
    struct { const void *ptr; uintptr_t offset_in_tu; } tc;
    struct TestTUData *s_data;
};
static bool tcg_tb_has_private_s_data(const TranslationBlock *tb)
{
    return tb->s_data != NULL;
}
static struct { unsigned htable[16]; } tb_ctx;
static bool mtcc_enabled;
static bool qemu_tcg_mtcc_enabled(void) { return mtcc_enabled; }
static unsigned lookups;
static TranslationBlock target;
static uint32_t tb_hash_func(uint64_t pp, uint64_t pc, uint32_t flags,
                             uint64_t cs, uint32_t cflags)
{ (void)pp; (void)pc; (void)flags; (void)cs; (void)cflags; return 0; }
static void *qht_lookup_custom(unsigned *table, const void *key, uint32_t hash,
                               bool (*match)(const void *, const void *))
{
    assert(table == &tb_ctx.htable[mtcc_enabled ? 3 : 0]);
    (void)hash;
    lookups++;
    return match(&target, key) ? &target : NULL;
}
""" + packing + ownership + production + r"""
int main(void)
{
    TranslationUnitPages pages = { .pages={{UINT64_MAX,0}} };
    struct TestTUData source_data = {0};
    char code[128];
    TranslationBlock source = { .pc=0x1000, .phys0=0x91000,
        .phys1=UINT64_MAX, .cs_base=7, .flags=3, .cflags=123,
        .misc_flags=3U << MF_MTCC_ID_SHIFT, .pages=&pages,
        .s_data=&source_data, .tc.ptr=code };
    target=source; target.pc=0x1010; target.phys0=0x91010;
    assert(hot_live_successor(&source,target.pc)==&target);
    target.pc=0x2010; target.phys0=0x42010; source.phys1=0x42000;
    assert(hot_live_successor(&source,target.pc)==&target);
    source.phys1=UINT64_MAX;
    unsigned prior=lookups;
    assert(!hot_live_successor(&source,target.pc) && lookups==prior);
    /* A hot TU may recover an internal edge to any of its validated pages,
     * including high GVA and physical bits. Plain TBs cannot borrow a TU map. */
    uint64_t vp=UINT64_C(0xffff801234560000);
    uint64_t pp=UINT64_C(0xabc12345000);
    pages.pages[0].vp_phys_hi=tu_page_desc_pack_vp(vp,pp);
    pages.pages[0].mix=(pp >> 12) & ((UINT64_C(1)<<28)-1);
    pages.pages[1].vp_phys_hi=UINT64_MAX;
    target.pc=vp+0x38; target.phys0=pp+0x38;
    assert(!hot_live_successor(&source,target.pc) && lookups==prior);
    source.tu=true;
    assert(!hot_live_successor(&source,target.pc) && lookups==prior);
    source.tier_hot=true;
    assert(hot_live_successor(&source,target.pc)==&target);
    source.tier_hot=false;
    source.tier_aot_cold=true;
    assert(hot_live_successor(&source,target.pc)==&target);
    mtcc_enabled=true;
    assert(hot_live_successor(&source,target.pc)==&target);
    target.phys0++;
    assert(!hot_live_successor(&source,target.pc));
    target.phys0--;
    target.cs_base++;
    assert(!hot_live_successor(&source,target.pc));
    target.cs_base--;
    target.flags++;
    assert(!hot_live_successor(&source,target.pc));
    target.flags--;
    target.cflags++;
    assert(!hot_live_successor(&source,target.pc));
    target.cflags--;
    prior=lookups;
    assert(!hot_live_successor(&source,vp+4096) && lookups==prior);
    source.pages=NULL;
    assert(!hot_live_successor(&source,target.pc) && lookups==prior);
    source.pages=&pages;
    pages.pages[0].vp_phys_hi=UINT64_MAX;
    assert(!hot_live_successor(&source,target.pc) && lookups==prior);
    pages.pages[0].vp_phys_hi = tu_page_desc_pack_vp(vp, pp);
    struct TestTUData local_data = {
        .next_tb = { &source, NULL }, .tu_tb_mode = TU_TB_MODE_PRIVATE,
    };
    TranslationBlock local = target;
    local.tu = local.tier_hot = true;
    local.s_data = &local_data;
    local.tc.ptr = code + 16;
    local.tc.offset_in_tu = 16;
    source_data.next_tb[1] = &local;

    /* The internal edge must use its owner-local copy even if a different
     * translation has the same global lookup key. */
    assert(hot_live_successor(&source, local.pc) == &local);
    target.pc++;
    assert(hot_live_successor(&source, local.pc) == &local);
    local.phys0++;
    assert(!hot_live_successor(&source, local.pc));
    local.phys0--;
    local.tc.offset_in_tu = 0;
    assert(!hot_live_successor(&source, local.pc));
    local.tc.offset_in_tu = 16;
    local_data.tu_tb_mode = 0;
    assert(!hot_live_successor(&source, local.pc));
    target.pc--;
    assert(hot_live_successor(&source, local.pc) == &target);
    puts("PASS live successors: validated mappings, context and owner-local edges");
}
"""
with tempfile.TemporaryDirectory(prefix='live-successor-') as tmp:
    c, exe = Path(tmp) / 'test.c', Path(tmp) / 'test'
    c.write_text(harness)
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) +
                   ['-std=gnu11', '-O2', '-Wall', '-Werror', str(c), '-o', str(exe)],
                   check=True)
    subprocess.run([str(exe)], check=True)
