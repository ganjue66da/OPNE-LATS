#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Check that live graph counters affect region admission without fake heat."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[4]
source = (root / 'target/i386/latx/sys-hotness.c').read_text()
start = source.index('static void hot_graph_observe(')
production = source[start:source.index('\n}', start) + 2]
harness = r"""
#include <assert.h>
#include <stdio.h>
#include "latx-hotness.h"
typedef struct { bool quicktrans; } TranslationBlock;
typedef struct { LatxHotTable table; } HotProfiler;
static bool counter_enabled;
""" + production + r"""
int main(void)
{
    static HotProfiler p;
    const LatxHotPolicy policy = LATX_HOT_POLICY_DEFAULT;
    TranslationBlock qt = { true }, native = { false };
    LatxHotBlock a = { .key={1,1,0}, .pc=16, .instructions=10, .eligible=true,
                      .links={2,0}, .executions=LATX_HOT_EXEC_COUNT };
    LatxHotBlock b = a;
    b.key.token=2; b.pc=32; b.links[0]=1;
    LatxHotCandidate c;
    hot_graph_observe(&p, &qt, &a, 0);
    assert(!latx_hot_candidate(&p.table,a.key,0,&policy,&c));
    counter_enabled=true;
    hot_graph_observe(&p, &native, &a, 0);
    assert(!latx_hot_candidate(&p.table,a.key,0,&policy,&c));
    a.executions=LATX_HOT_SUPPORT_COUNT-1;
    hot_graph_observe(&p, &qt, &a, 0);
    assert(!latx_hot_candidate(&p.table,a.key,0,&policy,&c));
    a.executions=LATX_HOT_EXEC_COUNT;
    hot_graph_observe(&p, &qt, &a, 0);
    hot_graph_observe(&p, &qt, &b, 0);
    assert(latx_hot_candidate(&p.table,a.key,0,&policy,&c));
    assert(c.count==2 && c.executions==2*LATX_HOT_EXEC_COUNT && !c.heat_ns);
    hot_graph_observe(&p, &qt, &a, 0);
    assert(latx_hot_candidate(&p.table,a.key,0,&policy,&c));
    assert(c.executions==2*LATX_HOT_EXEC_COUNT); /* Snapshot is cumulative. */
    p.table.now_ns = LATX_HOT_RECENT_NS + 1;
    hot_graph_observe(&p, &qt, &a, 0);
    hot_graph_observe(&p, &qt, &b, 0);
    assert(!latx_hot_candidate(&p.table,a.key,0,&policy,&c));
    a.executions += LATX_HOT_EXEC_COUNT;
    hot_graph_observe(&p, &qt, &a, 0);
    assert(latx_hot_candidate(&p.table,a.key,0,&policy,&c));
    assert(c.executions==LATX_HOT_EXEC_COUNT); /* Only the increase is fresh. */
    assert(!latx_hot_candidate(&p.table,a.key,8,&policy,&c));
    latx_hot_reset(&p.table);
    hot_graph_observe(&p, &qt, &a, 8);
    assert(!latx_hot_candidate(&p.table,a.key,8,&policy,&c));
    puts("PASS graph frequency: measured Quicktrans counts, no native/synthetic heat, no double credit, decay and generation");
}
"""
with tempfile.TemporaryDirectory(prefix='graph-frequency-') as tmp:
    c, exe = Path(tmp) / 'test.c', Path(tmp) / 'test'
    c.write_text(harness)
    subprocess.run(shlex.split(os.environ.get('CC', 'cc')) +
                   ['-std=gnu11', '-O2', '-Wall', '-Werror',
                    '-I' + str(root / 'target/i386/latx/include'), str(c),
                    str(root / 'target/i386/latx/hotness.c'), '-o', str(exe)], check=True)
    subprocess.run([str(exe)], check=True)
