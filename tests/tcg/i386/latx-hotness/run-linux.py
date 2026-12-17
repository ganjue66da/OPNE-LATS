#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Boot the hotspot fixture as Linux init with system-mode LATS."""
import argparse
import json
import os
from pathlib import Path
import re
import resource
import subprocess


def member(name, data, mode, inode, major=0, minor=0):
    name = name.encode() + b'\0'
    fields = [inode, mode, 0, 0, 1, 0, len(data), 0, 0,
              major, minor, len(name), 0]
    result = b'070701' + b''.join(f'{x:08x}'.encode() for x in fields) + name
    result += bytes(-len(result) % 4)
    return result + data + bytes(-len(data) % 4)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('binary', 'bios', 'kernel', 'guest', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    initrd = member('init', args.guest.read_bytes(), 0o100755, 1)
    initrd += member('dev', b'', 0o40755, 2)
    initrd += member('dev/console', b'', 0o20600, 3, 5, 1)
    initrd += member('TRAILER!!!', b'', 0, 4)
    (output / 'guest.cpio').write_bytes(initrd)
    env = {k: v for k, v in os.environ.items() if not k.startswith(
        ('LATS_', 'LATX_', 'QUICKTRANS_', 'IN_TB_', 'OUT_TB_'))}
    env.update(LATS_HOTNESS='1', TMPDIR=str(output))
    command = [str(args.binary.resolve()), '-L', str(args.bios.resolve()),
               '-m', '512', '-smp', '1', '-nographic', '-monitor', 'none',
               '-kernel', str(args.kernel.resolve()),
               '-initrd', str(output / 'guest.cpio'),
               '-append', 'console=ttyS0 rdinit=/init norandmaps',
               '-accel', 'tcg,mode=lat,mtcc=on,tb-size=128,thread=multi',
               '-cpu', 'Nehalem', '-latx',
               'select,hamt=1,aotsys=0,tumode=off,tu=off,rastoptp=off,'
               'lasx=off,fast_masked_v=off']
    (output / 'command.json').write_text(json.dumps(command, indent=2) + '\n')
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    with (output / 'vm.log').open('wb') as log:
        rc = subprocess.run(command, env=env, stdin=subprocess.DEVNULL,
                            stdout=log, stderr=subprocess.STDOUT,
                            timeout=60).returncode
    text = (output / 'vm.log').read_text(errors='replace')
    assert rc == 0 and 'HOTNESS_GUEST_PASS' in text
    assert 'HOTNESS_GUEST_FAIL' not in text and 'Kernel panic' not in text
    rows = [line for line in text.splitlines() if line.startswith('[LATS-HOT]')]
    summaries = [line for line in rows if 'requests=' in line]
    last = summaries[-1]
    counts = {k: int(v) for k, v in re.findall(
        r'(requests|captured|dropped)=(\d+)', last)}
    assert counts['captured'] + counts['dropped'] >= counts['requests'] * 0.9
    assert int(re.search(r' chained=(\d+)', last)[1]) > 0
    assert int(re.search(r' invalidated_records=(\d+)', last)[1]) > 0
    # Both hot loops must become selectable; cold startup is not enough.
    selected = [line for line in rows if 'reason=selected' in line]
    assert any('0x10000007' in line.split('members=')[-1] for line in selected)
    assert any('0x10001007' in line.split('members=')[-1] for line in selected)
    phase_b = text.split('HOTNESS_PHASE_B', 1)[1].split(
        'HOTNESS_PHASE_INVALIDATED', 1)[0]
    b_windows = {}
    old_heat = []
    for line in phase_b.splitlines():
        if 'reason=selected' not in line:
            continue
        epoch = int(re.search(r'epoch=(\d+)', line)[1])
        b_windows.setdefault(epoch, []).append(line)
        if ' pc=0x10000007 ' in line:
            old_heat.append(int(re.search(r'heat_ns=(\d+)', line)[1]))
    assert ' pc=0x10001007 ' in b_windows[max(b_windows)][0]
    assert len(old_heat) >= 2 and old_heat[-1] < old_heat[0]
    _, invalidated_and_after = text.split('HOTNESS_PHASE_INVALIDATED', 1)
    invalidated, after = invalidated_and_after.split('HOTNESS_PHASE_SMC', 1)
    assert any('reason=selected' in line and '0x10001007' in line
               for line in invalidated.splitlines())
    assert not any('reason=selected' in line and '0x10000007' in line
                   for line in invalidated.splitlines())
    assert any('reason=selected' in line and '0x10000007' in line
               for line in after.splitlines())
    print('HOTNESS_GUEST_PASS: chained loops, phase change, code invalidation')
    print(last)


if __name__ == '__main__':
    main()
