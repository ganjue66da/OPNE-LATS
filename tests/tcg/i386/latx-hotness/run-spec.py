#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Compare system SPEC runtimes and enforce a per-benchmark TU gap."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import signal
import statistics
import subprocess
import time


SPEC_INT = frozenset(('164.gzip', '175.vpr', '176.gcc', '181.mcf',
                      '186.crafty', '197.parser', '252.eon', '253.perlbmk',
                      '254.gap', '255.vortex', '256.bzip2', '300.twolf'))


def expected_benchmarks(command, selected):
    if selected:
        return set(selected)
    if '-append' in command:
        append = command[command.index('-append') + 1]
        if re.search(r'(?:^|\s)(?:train|ref)\s+1\s+int(?:\s|$)', append):
            return SPEC_INT
    raise ValueError('specify --benchmark for a command without a known workload set')


def check_benchmark_set(benchmarks, expected):
    actual = set(benchmarks)
    if actual != expected:
        missing = ','.join(sorted(expected - actual)) or '-'
        extra = ','.join(sorted(actual - expected)) or '-'
        raise ValueError(f'benchmark set mismatch: missing={missing}; extra={extra}')


def summarize(results, modes, repeats, max_gap_pct):
    failures = [f"{r['repeat']}-{r['mode']}: {r['error']}"
                for r in results if r.get('error')]
    names = sorted({name for r in results for name in r['benchmarks']})
    medians = {}
    for mode in modes:
        medians[mode] = {}
        for name in names:
            values = [r['benchmarks'][name] for r in results
                      if r['mode'] == mode and not r.get('error')
                      and name in r['benchmarks']]
            if len(values) != repeats:
                failures.append(f'{mode}/{name}: {len(values)}/{repeats} valid runs')
            elif values:
                medians[mode][name] = statistics.median(values)
    gaps = {}
    if 'tiered' in modes and 'tu' in modes:
        for name in names:
            if name in medians['tiered'] and name in medians['tu']:
                gap = (medians['tiered'][name] / medians['tu'][name] - 1) * 100
                gaps[name] = gap
                if gap > max_gap_pct + 1e-9:
                    failures.append(f'{name}: tiered TU gap {gap:.2f}% > {max_gap_pct:g}%')
        if not gaps:
            failures.append('no complete tiered/TU benchmark comparison')
    return dict(runs=results, median_seconds=medians, tiered_tu_gap_pct=gaps,
                max_tu_gap_pct=max_gap_pct, passed=not failures, failures=failures,
                measurement='SPEC workload runtime; train is not a reportable SPEC score')


def execute(argv, env, log_path, guest_path, timeout):
    start = time.monotonic()
    reason = None
    with log_path.open('wb') as log:
        process = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL,
            stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        try:
            while process.poll() is None:
                if sum(f.stat().st_size for f in (log_path, guest_path)
                       if f.exists()) > 16 * 1024 * 1024:
                    reason = 'log exceeded 16 MiB'
                elif time.monotonic() - start > timeout:
                    reason = 'timeout'
                if reason:
                    break
                time.sleep(.1)
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
    return process.returncode, reason


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--command', required=True, type=Path,
                   help='JSON command array, or object containing command')
    p.add_argument('--output', required=True, type=Path)
    p.add_argument('--repeats', type=int, default=3)
    p.add_argument('--mode', choices=('tb', 'tu', 'tiered'), action='append')
    p.add_argument('--budget-ns', type=int)
    p.add_argument('--counter', choices=('on', 'off'),
                   help='override cold Quicktrans execution counters in tiered mode')
    p.add_argument('--select-ns', type=int, help='override tiered selection cadence')
    p.add_argument('--counter-quantum', type=int,
                   help='initial cold-counter notification interval (power of two, 128..4096)')
    p.add_argument('--benchmark', action='append',
                   help='expected benchmark name, e.g. 186.crafty (repeatable)')
    p.add_argument('--profile', action='store_true',
                   help='enable timer profiling in reference modes for diagnosis')
    p.add_argument('--timeout', type=float, default=180)
    p.add_argument('--max-tu-gap-pct', type=float, default=5)
    p.add_argument('--quicktrans', action='store_true',
                   help='compare Quicktrans TB / native TU / Quicktrans tiered')
    args = p.parse_args()
    if args.repeats < 1 or args.timeout <= 0 or args.max_tu_gap_pct < 0:
        p.error('repeats/timeout must be positive and gap must be nonnegative')
    if args.budget_ns is not None and not 0 <= args.budget_ns <= 0xffffffff:
        p.error('budget must fit an unsigned 32-bit nanosecond count')
    if args.select_ns is not None and not 10000000 <= args.select_ns <= 1000000000:
        p.error('selection cadence must be between 10 ms and 1 s')
    if args.counter_quantum is not None and (not 128 <= args.counter_quantum <= 4096 or
            args.counter_quantum & (args.counter_quantum - 1)):
        p.error('counter quantum must be a power of two between 128 and 4096')
    command = json.loads(args.command.read_text())
    if isinstance(command, dict):
        command = command['command']
    if command.count('-serial') > 1:
        p.error('comparison supports one guest serial port')
    if '-serial' in command and command[command.index('-serial') + 1] not in ('stdio', 'mon:stdio'):
        p.error('remove the fixed serial destination; each run records a separate guest.log')
    try:
        expected = expected_benchmarks(command, args.benchmark)
    except ValueError as exc:
        p.error(str(exc))
    options_i = command.index('-latx') + 1
    options = [s for s in command[options_i].split(',') if s.split('=')[0]
               not in ('tu', 'tumode', 'tiered', 'aothot', 'aotsys')]
    modes = list(dict.fromkeys(args.mode or ['tb', 'tu', 'tiered']))
    args.output.mkdir(parents=True, exist_ok=False)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    # Recorded commands may start with taskset; locate the actual translator.
    binary = next((Path(a) for a in command if Path(a).name == 'lats-x86_64'), None)
    if binary is None or not binary.is_file():
        p.error('command must name an existing system-mode lats-x86_64 binary')
    binary_hash = hashlib.sha256(binary.read_bytes()).hexdigest()
    results = []
    for repeat in range(args.repeats):
        for mode in modes[repeat % len(modes):] + modes[:repeat % len(modes)]:
            run = args.output / f'{repeat + 1}-{mode}'
            run.mkdir()
            argv = command.copy()
            argv[options_i] = ','.join(options + ['aotsys=0', 'aothot=off',
                'tumode=' + ('off' if mode == 'tb' else 'jit'),
                'tiered=' + ('on' if mode == 'tiered' else 'off')])
            if '-serial' in argv:
                argv[argv.index('-serial') + 1] = 'file:' + str((run / 'guest.log').resolve())
            else:
                argv += ['-serial', 'file:' + str((run / 'guest.log').resolve())]
            env = {k: v for k, v in os.environ.items() if not k.startswith(
                ('LATS_', 'LATX_', 'QUICKTRANS_', 'IN_TB_', 'OUT_TB_'))}
            settings = dict(LATS_TIER_STATS='1', TMPDIR=str(run.resolve()))
            if args.profile:
                settings['LATS_HOTNESS'] = '1'
            if args.quicktrans:
                settings.update(LATS_FP_METADATA='0', LATS_FP_ADAPTIVE='0',
                                LATS_FP_ENV_PAIR='0')
                if mode != 'tu':
                    settings.update(LATX_QUICKTRANS='1', LATX_QUICKTRANS_STRICT='1',
                                    LATX_QUICKTRANS_STATS='1')
            if mode == 'tiered':
                if args.budget_ns is not None:
                    settings['LATS_HOT_BUDGET_NS'] = str(args.budget_ns)
                if args.counter is not None:
                    settings['LATS_HOT_COUNTER'] = str(int(args.counter == 'on'))
                if args.select_ns is not None:
                    settings['LATS_HOT_SELECT_NS'] = str(args.select_ns)
                if args.counter_quantum is not None:
                    settings['LATS_HOT_COUNTER_QUANTUM'] = str(args.counter_quantum)
            env.update(settings)
            (run / 'command.json').write_text(json.dumps(
                dict(command=argv, env=settings, binary_sha256=binary_hash), indent=2) + '\n')
            start = time.monotonic()
            result = dict(repeat=repeat + 1, mode=mode, benchmarks={}, counts={},
                quicktrans=args.quicktrans and mode != 'tu', binary_sha256=binary_hash)
            try:
                if hashlib.sha256(binary.read_bytes()).hexdigest() != binary_hash:
                    raise ValueError('translator changed during comparison')
                rc, reason = execute(argv, env, run / 'vm.log', run / 'guest.log', args.timeout)
                result['rc'] = rc
                if reason:
                    raise ValueError(reason)
                text = (run / 'vm.log').read_text(errors='replace')
                guest = (run / 'guest.log').read_text(errors='replace')
                if rc or 'runspec finished' not in guest or \
                   not re.search(r'Success: 1x\d+\.', guest) or \
                   'Kernel panic' in guest or 'FAILED' in guest:
                    raise ValueError('guest/SPEC failed; inspect vm.log')
                records = re.findall(r'Success (\d+\.[\w]+) ratio=[^,]+, runtime=([0-9.]+)', guest)
                if not records or len({n for n, _ in records}) != len(records):
                    raise ValueError('missing or duplicate benchmark runtimes')
                result['benchmarks'] = {n: float(v) for n, v in records}
                check_benchmark_set(result['benchmarks'], expected)
                if any(v <= 0 for v in result['benchmarks'].values()):
                    raise ValueError('nonpositive benchmark runtime')
                rows = [s for s in text.splitlines() if s.startswith('[LATS-TIER]')]
                if not rows:
                    raise ValueError('missing tier execution statistics')
                counts = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', rows[-1])}
                result['counts'] = counts
                if mode == 'tb' or args.budget_ns == 0 and mode == 'tiered':
                    if counts['tu_compiles']:
                        raise ValueError('TB/zero-budget run compiled TUs')
                elif mode == 'tu':
                    if not counts['tu_compiles'] or counts['promoted']:
                        raise ValueError('invalid full-TU reference')
                elif not counts['promoted'] or not counts['promoted_samples']:
                    raise ValueError('tiered run did not execute promoted TUs')
                if args.quicktrans and mode != 'tu':
                    if not counts['qt_compiles']:
                        raise ValueError('Quicktrans did not compile cold TBs')
                    if mode == 'tiered' and (not counts['qt_samples'] or
                        args.budget_ns != 0 and not counts['qt_promoted_members']):
                        raise ValueError('missing Quicktrans sampling/promotion evidence')
                if hashlib.sha256(binary.read_bytes()).hexdigest() != binary_hash:
                    raise ValueError('translator changed during run')
            except (ValueError, OSError, KeyError) as exc:
                result['error'] = str(exc)
            result['wall_seconds'] = time.monotonic() - start
            results.append(result)
            (run / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
            (args.output / 'results.json').write_text(json.dumps(
                summarize(results, modes, args.repeats, args.max_tu_gap_pct), indent=2) + '\n')
            print(json.dumps(result), flush=True)
    summary = summarize(results, modes, args.repeats, args.max_tu_gap_pct)
    print(json.dumps({k: v for k, v in summary.items() if k != 'runs'}, indent=2), flush=True)
    raise SystemExit(0 if summary['passed'] else 1)


if __name__ == '__main__':
    main()
