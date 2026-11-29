#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run production mixed-link proof with positive and negative page mappings."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[4]
source = (root / 'target/i386/latx/translator/translate.c').read_text()
start = source.index('static bool latxs_tucp_pages_cover(')
link = source.index('static bool latxs_tucp_link_can_bypass_check(', start)
end = source.index('\n}\n', link) + 2
production = source[start:end]
harness = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#define CONFIG_SOFTMMU 1
#define TRANSLATION_UNIT_MAX_PAGES 4
#define HF_CPL_MASK 3
#define IS_AOT_TB 1
#define TB_TU_PAGES(tb) ((tb)->pages)
#define tb_is_tu(tb) ((tb)->tu)
#define tb_tu_identity(tb) ((uintptr_t)(tb)->pages)
#define tb_page_addr1(tb) ((tb)->page1)
#define qatomic_read(p) (*(p))
typedef uint64_t tb_page_addr_t;
typedef struct {
    struct { uint64_t vp_phys_hi, mix; } pages[5];
    unsigned id;
} TranslationUnitPages;
typedef struct {
    TranslationUnitPages *pages;
    uint64_t page1, cs_base;
    unsigned flags, bool_flags;
    bool tu, tier_hot, quicktrans;
} TranslationBlock;
static bool option_tiered = true, fast_check = true;
static bool tucp_fast_direct_check(void) { return fast_check; }
""" + production + r"""
int main(void)
{
    TranslationUnitPages one = { .pages = {{0x1000,0x9100},{UINT64_MAX,0}} };
    TranslationUnitPages same = one;
    TranslationUnitPages two = { .pages = {{0x1000,0x9100},{0x2000,0x4200},
                                             {UINT64_MAX,0}}, .id = 1 };
    TranslationBlock plain = { .pages=&one, .flags=3, .page1=UINT64_MAX,
                                .quicktrans=true };
    TranslationBlock hot = { .pages=&same, .flags=3, .page1=UINT64_MAX,
                              .tu=true, .tier_hot=true };
    assert(latxs_tucp_link_can_bypass_check(&plain, &hot));
    assert(latxs_tucp_link_can_bypass_check(&hot, &plain));
    hot.pages = &two;
    assert(!latxs_tucp_link_can_bypass_check(&plain, &hot));
    assert(latxs_tucp_link_can_bypass_check(&hot, &plain));
    hot.pages = &same;
    same.pages[0].mix++;
    assert(!latxs_tucp_link_can_bypass_check(&plain, &hot));
    assert(!latxs_tucp_link_can_bypass_check(&hot, &plain));
    same = one;
    same.pages[0].vp_phys_hi++;
    assert(!latxs_tucp_link_can_bypass_check(&plain, &hot));
    same = one;
    plain.page1 = 0x2000;
    assert(!latxs_tucp_link_can_bypass_check(&plain, &hot));
    plain.page1 = UINT64_MAX;
    one.id = 1;
    assert(!latxs_tucp_link_can_bypass_check(&plain, &hot));
    one.id = 0;
    plain.bool_flags = IS_AOT_TB;
    assert(!latxs_tucp_link_can_bypass_check(&plain, &hot));
    plain.bool_flags = 0;
    hot.tier_hot = false;
    assert(!latxs_tucp_link_can_bypass_check(&plain, &hot));
    hot.tier_hot = true;
    plain.flags = 0;
    assert(!latxs_tucp_link_can_bypass_check(&plain, &hot));
    plain.flags = 3;
    plain.cs_base = 1;
    assert(!latxs_tucp_link_can_bypass_check(&plain, &hot));
    plain.cs_base = 0;
    option_tiered = false;
    assert(!latxs_tucp_link_can_bypass_check(&plain, &hot));
    option_tiered = true;
    fast_check = false;
    assert(!latxs_tucp_link_can_bypass_check(&plain, &hot));
    fast_check = true;
    plain.pages = NULL;
    assert(!latxs_tucp_link_can_bypass_check(&plain, &hot));
    puts("PASS mixed tier links: complete page proof and rejected mappings");
}
"""
with tempfile.TemporaryDirectory(prefix='tier-link-') as tmp:
    c, exe = Path(tmp) / 'test.c', Path(tmp) / 'test'
    c.write_text(harness)
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) +
                   ['-std=gnu11', '-O2', '-Wall', '-Werror', str(c), '-o', str(exe)],
                   check=True)
    subprocess.run([str(exe)], check=True)
