#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Run a system-mode Linux fixture in TB, TU or tiered mode."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import resource
import select
import socket
import struct
import subprocess
import sys
import time


def require_region(text, required, optional):
    """Require the exact loop, with only its known short RET tail permitted."""
    regions = [set(int(pc, 16) for pc in pcs.split(',')) for pcs in
               re.findall(r'\[LATS-HOT\].*reason=selected .*members=(\S+)', text)]
    promotions = [(int(pc, 16), int(count)) for pc, count in re.findall(
        r'\[LATS-PROMOTE\] pc=(0x[0-9a-f]+) result=tu members=(\d+) ', text)]
    assert any(required <= members <= required | optional and
               any(pc in required and count == len(members)
                   for pc, count in promotions) for members in regions)


def phase_sections(text):
    sections = re.split(r'^\[LATS-FIXTURE\] (\w+).*\n', text, flags=re.M)
    return dict(zip(sections[1::2], sections[2::2]))


def require_native_phases(text):
    sections = phase_sections(text)

    def check(phase, pc, cached):
        relevant = [int(m) for m in re.findall(
            rf'^\[LATS-HOT-SAMPLE\].* pc={pc:#x} .* aot=([01]) ',
            sections[phase], re.M)]
        assert relevant, (phase, 'no execution samples')
        assert bool(sum(relevant)) == cached, (phase, relevant[:10])
        return dict(aot=sum(relevant), jit=relevant.count(0))

    evidence = {}
    for edge in ('NEXT', 'TARGET'):
        assert f'HOTNESS_AOT_{edge}_PASS' in sections
        assert f'HOTNESS_AOT_{edge}_TAKE' in sections
    # NEXT's warm path samples its internal backedge. TARGET's cold path
    # samples at the outlined check while actually taking the external edge.
    for phase, pc, cached in (
        ('HOTNESS_AOT_NEXT_WARM', 0x1000affb, True),
        ('HOTNESS_AOT_TARGET_TAKE', 0x1000c00c, True),
        ('HOTNESS_CALL_LOOP_BEGIN', 0x1000400c, True),
        ('HOTNESS_SIMD_BEGIN', 0x10006009, True),
        ('HOTNESS_CROSS_PAGE_BEGIN', 0x10009001, True),
        ('HOTNESS_CROSS_PAGE_SMC', 0x10009001, False),
        ('HOTNESS_CROSS_PAGE_REMAP', 0x10009001, False),
        ('HOTNESS_CROSS_PAGE_RESTORE', 0x10009001, True),
        ('HOTNESS_BOUNDARY_BEGIN', 0x10010000, True),
        ('HOTNESS_BOUNDARY_REMAP', 0x10010000, False),
        ('HOTNESS_BOUNDARY_RESTORE', 0x10010000, True),
        ('HOTNESS_PHASE_A', 0x10000007, True),
        ('HOTNESS_PHASE_SMC', 0x10000007, False),
    ):
        evidence[phase] = check(phase, pc, cached)
    # The cached loop always executes the ADD at 0x10008ffe before the
    # sampled backedge at 0x10009001. Changing only the ADD's immediate on
    # page 1 must withdraw the whole TU, including the unchanged backedge.
    for phase in ('HOTNESS_CROSS_PAGE_SMC', 'HOTNESS_CROSS_PAGE_REMAP'):
        assert not re.search(r'^\[LATS-HOT-SAMPLE\].* pc=0x10008ffe .* aot=1 ',
                             sections[phase], re.M)
    for edge in ('NEXT', 'TARGET'):
        for stage in ('WARM', 'TAKE'):
            assert '[TB-FLUSH] mtcc=1 ' not in sections[
                f'HOTNESS_AOT_{edge}_{stage}']
    if 'HOTNESS_RECYCLE_RELOAD' in sections:
        assert '[TB-FLUSH] mtcc=1 ' in sections['HOTNESS_RECYCLE_BEGIN']
        evidence['HOTNESS_RECYCLE_RELOAD'] = check(
            'HOTNESS_RECYCLE_RELOAD', 0x10000007, True)
    return evidence


def native_cache_parser():
    module = importlib.util.spec_from_file_location(
        'aot_format', Path(__file__).resolve().parent.parent / 'latx-aot' /
        'check-cross-page-tu-format.py')
    checker = importlib.util.module_from_spec(module)
    module.loader.exec_module(checker)
    return checker


def require_native_cache(path):
    checker = native_cache_parser()
    data = path.read_bytes()
    evidence = {}

    def visit(record, blocks, count, dependencies):
        tier = checker.TU_HEAD.unpack_from(data, record)[-1]
        members = {struct.unpack_from('<Q', data, offset)[0]: offset for offset in
                   range(blocks, blocks + count * checker.AOT_BLOCK_SIZE,
                         checker.AOT_BLOCK_SIZE)}
        if 0x10008ffe in members:
            assert tier & checker.AOT_TU_TIER_MASK == checker.AOT_TU_TIER_HOT
            required = {0x10008ffe, 0x10009001}
            assert required <= members.keys() <= required | {
                0x10008000, 0x10009005}, members.keys()
            assert tuple(delta for delta, _ in dependencies) == (0, 0x1000)
            assert dependencies[0][1] != dependencies[1][1]
            at = members[0x10008ffe]
            page1 = struct.unpack_from('<Q', data, at + 16)[0]
            size, insns = struct.unpack_from('<HH', data, at + 160)
            backedge_phys = struct.unpack_from('<Q', data,
                                               members[0x10009001] + 8)[0]
            assert (size, insns) == (3, 1)
            assert page1 == backedge_phys & ~0xfff
            evidence['spanning_member'] = dict(size=size, insns=insns,
                                               members=sorted(members), pages=2)
        tail = tier & ~checker.AOT_TU_TIER_MASK
        if not tail:
            return
        if {0x10002007, 0x10010000} <= members.keys():
            assert tuple(d for d, _ in dependencies) == (0, 0xe000)
            evidence['remote_dependency_pages'] = len(dependencies)
        for guard, external, edge in ((0x1000affb, 0x1000b000, 0),
                                      (0x1000c00c, 0x1000d000, 1)):
            if guard in members:
                at = members[guard]
                assert external not in members, (guard, 'cold arm was saved')
                next_pc = struct.unpack_from('<Q', data, at + 24 + edge * 8)[0]
                assert next_pc == external, (guard, next_pc, external)
                start = struct.unpack_from('<Q', data, at + 64)[0]
                insn = struct.unpack_from('<H', data, at + 148 + edge * 2)[0]
                assert insn != 0xffff and start + insn >= tail, (guard, 'no tail slot')
                evidence[f'tail_slot_{edge}'] = start + insn
        if {0x1000c008, 0x1000c015} <= members.keys():
            # The saved host B must land at the earlier member in this same TU.
            branch = struct.unpack_from('<i', data, members[0x1000c015] + 128)[0]
            target = struct.unpack_from('<Q', data, members[0x1000c008] + 64)[0]
            assert 0 <= target < branch < tail
            word = struct.unpack_from('<I', data,
                blocks + count * checker.AOT_BLOCK_SIZE + branch)[0]
            assert word >> 26 == 0x14, hex(word)
            imm = ((word & 0x3ff) << 16) | ((word >> 10) & 0xffff)
            imm = (imm ^ (1 << 25)) - (1 << 25)
            assert branch + 4 * imm == target, (branch, target, imm)
            evidence['internal_backedge'] = [branch, target]

    checker.parse_cache_bytes(data, require_entry_index=True, visit_tu=visit)
    assert evidence.keys() == {'remote_dependency_pages', 'tail_slot_0',
                               'tail_slot_1', 'internal_backedge',
                               'spanning_member'}, evidence
    return evidence


def require_native_growth(text):
    # In the seed, the cross-page cold TARGET was never executed. Replay
    # first runs the cached owner, then makes that successor hot enough to join.
    sections = phase_sections(text)
    rows = re.findall(r'^\[LATS-PROMOTE\] pc=(0x1000c[0-9a-f]{3}|0x1000d000) '
                      r'result=tu members=(\d+) .* source_aot_hot_members=(\d+)$',
                      sections['HOTNESS_AOT_TARGET_TAKE'], re.M)
    growth = [dict(pc=pc, members=int(count), cached=int(cached))
              for pc, count, cached in rows if int(count) > int(cached) > 0]
    assert growth, 'the cached TARGET owner did not grow online'
    return growth


OVERLAP_OWNER = {0x10011ffe, 0x10012001, 0x10012005, 0x1001200d, 0x10012010}
OVERLAP_SUCCESSOR = 0x10012020


def require_overlap_growth(text):
    sections = phase_sections(text)
    assert 'HOTNESS_OVERLAP_PASS' in sections
    warm = sections['HOTNESS_OVERLAP_WARM']
    hot = sections['HOTNESS_OVERLAP_GROW']
    growth = []
    for row in re.finditer(r'^\[LATS-PROMOTE\] pc=(0x10011ffe|0x100120[0-9a-f]{2}) '
                           r'result=tu members=(\d+) .* source_local_members=(\d+) '
                           r'source_qt_members=\d+ source_aot_hot_members=(\d+)$',
                           hot, re.M):
        pc, count, local, cached = row.groups()
        if not int(count) > int(cached) > 0 or not int(local):
            continue
        # Sampling the old owner may only become possible after taking the
        # new edge, but it must execute before the successful promotion.
        samples = re.findall(r'^\[LATS-HOT-SAMPLE\].* pc=(0x[0-9a-f]+) '
                             r'optimized=1 .* aot=1 ', warm + hot[:row.start()], re.M)
        assert any(int(sample, 16) in OVERLAP_OWNER for sample in samples), (
            'the overlapping cached TU did not run before promotion')
        growth.append(dict(pc=pc, members=int(count), local=int(local),
                           cached=int(cached)))
    assert growth, 'the overlapping cached TU did not include the new hot code'
    return growth


def require_overlap_saved(path):
    checker = native_cache_parser()
    data = path.read_bytes()
    evidence = []
    required = OVERLAP_OWNER | {OVERLAP_SUCCESSOR}

    def visit(record, blocks, count, dependencies):
        tier = checker.TU_HEAD.unpack_from(data, record)[-1]
        members = {struct.unpack_from('<Q', data, off)[0] for off in
                   range(blocks, blocks + count * checker.AOT_BLOCK_SIZE,
                         checker.AOT_BLOCK_SIZE)}
        if required <= members:
            assert tier & checker.AOT_TU_TIER_MASK == checker.AOT_TU_TIER_HOT
            assert len(members) == count
            assert tuple(delta for delta, _ in dependencies) == (0, 0x1000)
            evidence.append(dict(members=sorted(members), pages=2))

    checker.parse_cache_bytes(data, require_entry_index=True, visit_tu=visit)
    assert evidence, 'the complete expanded hot TU was not saved'
    return evidence


def require_supplemental(text):
    sections = phase_sections(text)
    evidence = {}
    for phase, pc in (('HOTNESS_PHASE_A', 0x10000007),
                      ('HOTNESS_PHASE_B', 0x10001007)):
        before, promotion, after = sections[phase].partition(
            f'[LATS-PROMOTE] pc={pc:#x} result=tu ')
        assert promotion, (phase, 'no online upgrade')
        pattern = rf'^\[LATS-HOT-SAMPLE\].* pc={pc:#x} optimized='
        cold = re.findall(pattern + r'0 .* aot=1 supplemental=1$', before, re.M)
        hot = re.findall(pattern + r'1 .* aot=0 supplemental=0$', after, re.M)
        assert cold and hot, (phase, 'missing sample before or after upgrade')
        evidence[f'{pc:#x}'] = dict(supplemental_samples=len(cold),
                                   promoted_samples=len(hot))
    return evidence


def run_fixture(command, env, output, timeout=90):
    # Serial output has its own stream. The guest waits at each phase marker
    # until its boundary has been appended to the host log in one write.
    # A phase can therefore start executing only after its marker is visible.
    host, serial = socket.socketpair()
    command += ['-chardev', f'socket,id=fixture,fd={serial.fileno()}',
                '-serial', 'chardev:fixture']
    (output / 'command.json').write_text(json.dumps(
        dict(command=command, env={k: v for k, v in env.items() if
             k.startswith(('LATS_', 'LATX_'))}), indent=2) + '\n')
    with host, serial, (output / 'vm.log').open('ab', buffering=0) as log, \
            (output / 'guest.log').open('wb') as guest:
        process = subprocess.Popen(command, env=env, stdin=subprocess.DEVNULL,
                                   stdout=log, stderr=subprocess.STDOUT,
                                   pass_fds=(serial.fileno(),))
        serial.close()
        deadline = time.monotonic() + timeout
        pending = b''
        try:
            while True:
                left = deadline - time.monotonic()
                if left <= 0 or not select.select([host], [], [], left)[0]:
                    raise subprocess.TimeoutExpired(command, timeout)
                chunk = host.recv(4096)
                if not chunk:
                    break
                guest.write(chunk)
                *lines, pending = (pending + chunk).split(b'\n')
                for line in lines:
                    if line.startswith(b'HOTNESS_SYNC '):
                        marker = line[len(b'HOTNESS_SYNC '):].rstrip(b'\r')
                        log.write(b'\n[LATS-FIXTURE] ' + marker + b'\n')
                        host.sendall(b'\n')
            return process.wait(timeout=max(0, deadline - time.monotonic()))
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def cache_snapshot(cache):
    files = {}
    for path in sorted(cache.rglob('*')):
        key = str(path.relative_to(cache))
        if path.is_dir():
            files[key + '/'] = None
            continue
        digest = hashlib.sha256()
        with path.open('rb') as source:
            for block in iter(lambda: source.read(65536), b''):
                digest.update(block)
        files[key] = digest.hexdigest()
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('binary', 'bios', 'kernel', 'guest', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--mode', choices=('tb', 'tu', 'tiered'), required=True)
    parser.add_argument('--aot', choices=('off', 'all', 'hot'), default='off')
    parser.add_argument('--cache', type=Path)
    parser.add_argument('--aot-cross-page', action='store_true')
    parser.add_argument('--aot-coverage', type=int, choices=range(101),
                        metavar='0..100')
    parser.add_argument('--aot-entry-index', choices=('on', 'off', 'shadow'))
    parser.add_argument('--budget-ns', type=int)
    parser.add_argument('--aot-lookup-budget-ns', '--aot-layout-budget-ns',
                        type=int, help='override the per-vCPU AOT budget per 100 ms')
    parser.add_argument('--counter', choices=('on', 'off'))
    parser.add_argument('--select-ns', type=int)
    parser.add_argument('--smp', type=int, default=1)
    parser.add_argument('--tb-size', type=int, default=128)
    parser.add_argument('--ras', action='store_true')
    parser.add_argument('--intopt', choices=(2, 3), type=int, default=2)
    parser.add_argument('--reload', action='store_true')
    parser.add_argument('--native-reload', action='store_true',
                        help='require read-only execution of saved host code')
    parser.add_argument('--tb-cache-reload', action='store_true',
                        help='require read-only TB execution and online promotion')
    parser.add_argument('--layout-reload', action='store_true',
                        help='require read-only hot AOT layout reuse')
    parser.add_argument('--reject-cache', action='store_true',
                        help='require read-only rejection and JIT fallback')
    parser.add_argument('--check-native-phases', action='store_true',
                        help='check cached execution and JIT after code changes')
    parser.add_argument('--check-native-growth', action='store_true',
                        help='require a loaded hot TU to include a newly hot edge')
    parser.add_argument('--check-overlap-growth', action='store_true',
                        help='check growth of a cached TU and, on writable reload, save it')
    parser.add_argument('--check-supplemental', action='store_true',
                        help='check AOT single-block execution and online upgrade')
    parser.add_argument('--trace-hot-samples', action='store_true',
                        help='trace sampled PCs and translation origins')
    parser.add_argument('--no-aot-load', action='store_true',
                        help='record a cache without loading runtime AOT files')
    parser.add_argument('--quicktrans', action='store_true',
                        help='Quicktrans cold TBs with native hot TUs')
    parser.add_argument('--jmp-flush-trace', action='store_true',
                        help='require selective dependent-page jump-cache flush')
    parser.add_argument('--latx-option', action='append', default=[],
                        help='append one -latx option after the test options')
    parser.add_argument('--qemu-arg', action='append', default=[],
                        help='append a QEMU command-line option')
    args = parser.parse_args()
    reload_checks = (args.native_reload, args.layout_reload,
                     args.tb_cache_reload, args.reject_cache)
    read_only = any(reload_checks)
    if (args.check_native_phases or args.check_supplemental) and not args.native_reload:
        parser.error('phase and supplemental checks require --native-reload')
    if sum(reload_checks) > 1:
        parser.error('choose one read-only reload mode')
    cache_kind = 'all' if args.tb_cache_reload else 'hot'
    if read_only and (args.mode != 'tiered' or args.aot != cache_kind or not args.cache):
        parser.error(f'read-only AOT needs --mode tiered --aot {cache_kind} --cache')
    if args.reject_cache and (args.reload or args.budget_ns == 0):
        parser.error('--reject-cache needs a JIT fallback run')
    if args.tb_cache_reload and args.budget_ns == 0:
        parser.error('--tb-cache-reload needs a promotion budget')
    if args.aot_lookup_budget_ns is not None and (
            not (read_only or args.reload) or
            not 0 <= args.aot_lookup_budget_ns <= 100000000):
        parser.error('--aot-lookup-budget-ns requires AOT reload and 0..100000000')
    args.reload |= read_only and not args.reject_cache
    if args.no_aot_load and (read_only or args.reload or args.aot == 'off'):
        parser.error('--no-aot-load needs a recording run')
    if args.quicktrans and args.ras and args.mode != 'tiered':
        parser.error('Quicktrans with TP-based RAS requires tiered mode')
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    module = importlib.util.spec_from_file_location(
        'fixture', Path(__file__).with_name('run-linux.py'))
    sys.dont_write_bytecode = True
    fixture = importlib.util.module_from_spec(module)
    module.loader.exec_module(fixture)
    initrd = fixture.member('init', args.guest.read_bytes(), 0o100755, 1)
    initrd += fixture.member('dev', b'', 0o40755, 2)
    initrd += fixture.member('dev/console', b'', 0o20600, 3, 5, 1)
    initrd += fixture.member('TRAILER!!!', b'', 0, 4)
    (output / 'guest.cpio').write_bytes(initrd)
    env = {k: v for k, v in os.environ.items() if not k.startswith(
        ('LATS_', 'LATX_', 'QUICKTRANS_', 'IN_TB_', 'OUT_TB_'))}
    cache = (args.cache or output / 'cache').resolve()
    env.update(LATS_TIER_STATS='1', LATS_HOT_LOG='1', TMPDIR=str(output),
               LATS_AOT_CACHE_DIR=str(cache))
    if args.check_native_growth and (not args.check_native_phases or
                                     args.budget_ns == 0):
        parser.error('--check-native-growth requires --check-native-phases and a promotion budget')
    if args.check_overlap_growth and (not args.reload or args.layout_reload or
                                      args.budget_ns == 0):
        parser.error('--check-overlap-growth requires native reload and promotions')
    if (args.check_native_phases or args.check_supplemental or
            args.check_overlap_growth or args.trace_hot_samples):
        env['LATS_HOT_TRACE'] = '1'
    if args.check_native_phases:
        env['LATX_TB_FLUSH_LOG'] = '1'
    if args.aot_entry_index:
        env.update(LATS_AOT_ENTRY_INDEX=args.aot_entry_index, LATS_AOT_PERF='1')
    if args.no_aot_load or args.reload or read_only:
        env['LATS_AOT_PERF'] = '1'
    if read_only:
        cache_before = cache_snapshot(cache)
        user_cache = 'sys-aot-user' if args.tb_cache_reload else 'hot/sys-aot-user'
        assert user_cache in cache_before
    if args.quicktrans:
        env.update(LATS_FP_METADATA='0', LATS_FP_ADAPTIVE='0',
                   LATS_FP_ENV_PAIR='0')
        # The all-TU reference must not enter the standalone fast-TU path.
        if args.mode != 'tu':
            env.update(LATX_QUICKTRANS='1', LATX_QUICKTRANS_STRICT='1',
                       LATX_QUICKTRANS_STATS='1')
    if args.counter is not None:
        env['LATS_HOT_COUNTER'] = '1' if args.counter == 'on' else '0'
    if args.select_ns is not None:
        env['LATS_HOT_SELECT_NS'] = str(args.select_ns)
    if args.budget_ns is not None:
        env['LATS_HOT_BUDGET_NS'] = str(args.budget_ns)
    if args.aot_lookup_budget_ns is not None:
        env['LATS_AOT_LOOKUP_BUDGET_NS'] = str(args.aot_lookup_budget_ns)
    tumode = ('off' if args.aot == 'off' else 'aot') if args.mode == 'tb' else (
        'jit' if args.aot == 'off' or args.tb_cache_reload else 'both')
    options = ('select,hamt=1,lasx=off,fast_masked_v=off,'
               f'rastoptp={"on" if args.ras else "off"},intopt={args.intopt},'
               f'tumode={tumode},'
               f'tiered={"on" if args.mode == "tiered" else "off"},'
               f'aotsys={0 if args.aot == "off" else 1},'
               f'aothot={"on" if args.aot == "hot" else "off"},'
               'waitaot=on,llvmaot=off')
    if read_only:
        options += ',aotsave=off'
    if args.layout_reload:
        options += ',aothotlayout=on'
    if args.no_aot_load:
        options += ',aotload=off'
    if args.aot_cross_page:
        options += ',aottucp=on'
    if args.aot_coverage is not None:
        options += f',aotcoverage={args.aot_coverage}'
    if args.jmp_flush_trace:
        args.qemu_arg += ['-trace', 'enable=tb_jmp_cache_flush_mapping']
    if args.mode == 'tb' and args.aot == 'hot':
        env['LATS_HOTNESS'] = '1'
    options += ''.join(',' + option for option in args.latx_option)
    command = [str(args.binary.resolve()), '-L', str(args.bios.resolve()),
               '-m', '512', '-smp', str(args.smp), '-nographic',
               '-monitor', 'none', '-kernel', str(args.kernel.resolve()),
               '-initrd', str(output / 'guest.cpio'),
               '-append', 'console=ttyS0 rdinit=/init norandmaps',
               '-accel',
               f'tcg,mode=lat,mtcc=on,tb-size={args.tb_size},thread=multi',
               '-cpu', 'Nehalem', '-latx', options] + args.qemu_arg
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    start = time.monotonic()
    rc = run_fixture(command, env, output)
    text = (output / 'vm.log').read_text(errors='replace')
    guest = (output / 'guest.log').read_text(errors='replace')
    assert rc == 0 and 'HOTNESS_GUEST_PASS' in guest, guest[-3000:] + text[-2000:]
    assert 'HOTNESS_GUEST_FAIL' not in guest and 'Kernel panic' not in guest
    assert 'Invalid parameter' not in text, text[:2000]
    assert '[LATS-FIXTURE] HOTNESS_PHASE_SMC' in text, (
        'rebuild the tiered guest with -DHOTNESS_PHASE_SYNC')
    stats = [s for s in text.splitlines() if s.startswith('[LATS-TIER]')][-1]
    counts = {k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', stats)}
    if args.no_aot_load or read_only:
        perf = [json.loads(line[len('[AOT-PERF] '):])
                for line in text.splitlines() if line.startswith('[AOT-PERF] ')]
        loads = [event for event in perf if event['event'] == 'load_file']
    if args.no_aot_load:
        assert not counts['aot_samples'] and not counts['aot_layout_samples']
        assert not loads
    if read_only:
        cache_after = cache_snapshot(cache)
        assert cache_before == cache_after, (cache_before, cache_after)
        user_loads = [event for event in loads if event['kind'] == 'user']
        assert len(user_loads) == 1
        assert user_loads[0]['integrity_ok'] == (not args.reject_cache), user_loads
        assert '[LATS-AOT-OUTPUT]' not in text
    if args.reject_cache:
        assert counts['aot_layout_compiles'] == 0
        assert counts['aot_layout_samples'] == 0 and counts['aot_samples'] == 0
    if args.mode == 'tb':
        assert counts['tu_compiles'] == 0
    elif args.mode == 'tu':
        assert counts['tu_compiles'] > 0 and counts['promoted'] == 0
    elif args.tb_cache_reload:
        assert counts['aot_samples'] > 0 and counts['aot_tb_promotions'] > 0
        assert counts['promoted_samples'] > 0
        assert counts['aot_layout_compiles'] == counts['aot_layout_samples'] == 0
    elif args.layout_reload or args.native_reload:
        if args.aot_lookup_budget_ns == 0:
            # A valid file stays unchanged when budget skips force JIT only.
            assert counts['aot_lookup_budget_skips'] > 0
            assert counts['aot_lookups'] == counts['aot_load_hits'] == 0
            assert counts['aot_samples'] == counts['aot_layout_compiles'] == 0
            assert counts['aot_layout_samples'] == 0
            if args.budget_ns != 0:
                assert counts['promoted'] > 0 and counts['promoted_samples'] > 0
        elif args.layout_reload:
            assert counts['aot_load_hits'] == counts['aot_samples'] == 0
            assert counts['aot_lookups'] > 0 and counts['aot_lookup_ns'] > 0
            assert counts['aot_layout_rebuild_ns'] > 0
            assert counts['aot_layout_compiles'] > 0 and counts['aot_layout_samples'] > 0
        else:
            assert counts['aot_load_hits'] > 0 and counts['aot_samples'] > 0
            assert counts['aot_layout_compiles'] == counts['aot_layout_samples'] == 0
            assert counts['aot_layout_rebuild_ns'] == 0
    elif args.reload:
        assert counts['aot_samples'] > 0
    elif args.budget_ns == 0:
        assert counts['promoted'] == 0 and counts['tu_compiles'] == 0
    else:
        assert counts['promoted'] > 0 and counts['promoted_samples'] > 0
        for pc in ('0x10000007', '0x10001007'):
            assert re.search(r'\[LATS-PROMOTE\] pc=' + pc + r' result=tu', text)
        # SMC must invalidate the old owner, then allow the new code to upgrade.
        assert re.search(r'\[LATS-PROMOTE\] pc=0x10000007 result=tu',
                         text.split('HOTNESS_PHASE_SMC', 1)[1])
    if args.quicktrans and args.mode != 'tu':
        assert counts['qt_compiles'] > 0
        if args.mode == 'tiered':
            assert counts['qt_samples'] > 0
            if args.budget_ns != 0 and not args.reload:
                assert counts['qt_promoted_members'] > 0
                assert re.search(r'\[LATS-PROMOTE\].*result=tu .*'
                                 r'source_qt_members=[1-9]\d*', text)
    if 'HOTNESS_CALL_LOOP_BEGIN' in guest:
        assert '[LATS-FIXTURE] HOTNESS_CALL_LOOP_BEGIN' in text
        assert 'HOTNESS_CALL_LOOP_PASS' in text
        if args.mode == 'tiered' and args.budget_ns != 0 and not args.reload:
            call_phase = text.split('HOTNESS_CALL_LOOP_BEGIN', 1)[1].split(
                'HOTNESS_CALL_LOOP_PASS', 1)[0]
            require_region(call_phase, {0x10004007, 0x1000400c}, {0x10004010})
    if 'HOTNESS_COLD_FLAGS_BEGIN' in guest:
        assert '[LATS-FIXTURE] HOTNESS_COLD_FLAGS_BEGIN' in text
        assert 'HOTNESS_COLD_FLAGS_PASS' in text
        if args.mode == 'tiered' and args.budget_ns != 0 and not args.reload:
            phase = text.split('HOTNESS_COLD_FLAGS_BEGIN', 1)[1].split(
                'HOTNESS_COLD_FLAGS_PASS', 1)[0]
            assert re.search(r'\[LATS-PROMOTE\] pc=0x1000aff9 result=tu ', phase)
    if 'HOTNESS_COLD_TARGET_FLAGS_BEGIN' in guest:
        assert '[LATS-FIXTURE] HOTNESS_COLD_TARGET_FLAGS_BEGIN' in text
        assert 'HOTNESS_COLD_TARGET_FLAGS_PASS' in text
        if args.mode == 'tiered' and args.budget_ns != 0 and not args.reload:
            phase = text.split('HOTNESS_COLD_TARGET_FLAGS_BEGIN', 1)[1].split(
                'HOTNESS_COLD_TARGET_FLAGS_PASS', 1)[0]
            require_region(phase, {0x1000c005, 0x1000c00e}, set())
    if 'HOTNESS_SIMD_BEGIN' in guest:
        assert '[LATS-FIXTURE] HOTNESS_SIMD_BEGIN' in text
        assert 'HOTNESS_SIMD_PASS' in text
        if args.mode == 'tiered' and args.budget_ns != 0 and not args.reload:
            simd_phase = text.split('HOTNESS_SIMD_BEGIN', 1)[1].split(
                'HOTNESS_SIMD_PASS', 1)[0]
            assert re.search(r'\[LATS-PROMOTE\] pc=0x10006009 result=tu ',
                             simd_phase)
    if 'HOTNESS_CROSS_PAGE_BEGIN' in guest:
        for marker in ('BEGIN', 'SMC', 'REMAP', 'PASS'):
            assert '[LATS-FIXTURE] HOTNESS_CROSS_PAGE_' + marker in text
        if args.mode == 'tiered' and args.budget_ns != 0 and not args.reload:
            for begin, end in (('BEGIN', 'SMC'), ('SMC', 'REMAP'), ('REMAP', 'PASS')):
                phase = text.split('HOTNESS_CROSS_PAGE_' + begin, 1)[1].split(
                    'HOTNESS_CROSS_PAGE_' + end, 1)[0]
                require_region(phase, {0x10008ffe, 0x10009001}, {0x10009005})
    if 'HOTNESS_BOUNDARY_BEGIN' in guest:
        assert '[LATS-FIXTURE] HOTNESS_BOUNDARY_BEGIN' in text
        assert 'HOTNESS_BOUNDARY_REMAP' in text and \
            'HOTNESS_BOUNDARY_PASS' in text
        if args.jmp_flush_trace:
            before_remap = text.rsplit(
                '[LATS-FIXTURE] HOTNESS_BOUNDARY_REMAP', 1)[0]
            rows = [line for line in before_remap.splitlines()
                    if line.startswith('tb_jmp_cache_flush_mapping ') and
                    'addr=0x10010000 ' in line]
            assert rows, 'missing remote dependency-page flush'
            buckets = int(rows[-1].rsplit('buckets=', 1)[1], 16)
            assert buckets == 0x18000, hex(buckets)
        if args.mode == 'tiered' and args.budget_ns != 0 and not args.reload:
            before_remap = text.split('HOTNESS_BOUNDARY_REMAP', 1)[0]
            require_region(before_remap, {0x10002007, 0x10010000}, {0x1001000b})
            if args.quicktrans:
                assert counts['qt_tu_links'] > 0 and counts['tu_qt_links'] > 0
            else:
                assert counts['tb_tu_bypass'] > 0 and counts['tu_tb_bypass'] > 0
    coverage = [{k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', row)}
                for row in text.splitlines()
                if row.startswith('[LATS-AOT-COVERAGE]')]
    for row in coverage:
        expected = (row['eligible'] * row['target'] + 99) // 100
        assert row['selected'] == max(expected, row['hot']), row
        assert row['selected'] == row['hot'] + row['measured'] + row['fallback'], row
        assert row['quicktrans'] <= row['selected'] - row['hot'], row
        assert row['written'] > 0 and row['selected'] <= row['eligible'], row
        if args.aot_coverage is not None:
            assert row['target'] == args.aot_coverage, row
    if coverage and all(row['target'] == 0 for row in coverage):
        # Zero coverage selects only hot seeds. Complete owners may also
        # include validated cold neighbours, counted separately by the saver.
        regions = [{k: int(v) for k, v in re.findall(r'(\w+)=(\d+)', row)}
                   for row in text.splitlines()
                   if row.startswith('[LATS-AOT-REGIONS]')]
        assert len(regions) >= len(coverage), (regions, coverage)
        assert all(row['ordinary_seeds'] == 0 for row in regions), regions
        assert sum(row['written'] for row in coverage) <= (
            sum(row['selected'] for row in coverage) +
            sum(row['added'] + row.get('local_members', 0)
                for row in regions)), (regions, coverage)
    if args.aot == 'hot' and not args.reload and not read_only:
        if args.aot_coverage:
            assert any(row['selected'] > row['hot'] for row in coverage), coverage
            if args.quicktrans:
                assert sum(row['quicktrans'] for row in coverage) > 0, coverage
        elif args.aot_coverage == 0:
            assert coverage and all(row['selected'] == row['hot']
                                    for row in coverage), coverage
        if args.budget_ns != 0:
            filtered = re.findall(r'\[LATS-AOT-FILTER\] mode=hot hot=(\d+) '
                                  r'cold=(\d+) selected=(\d+)', text)
            assert any(int(h) > 0 and int(c) > 0 and int(s) > 0
                       for h, c, s in filtered), filtered
            assert '[LATS-AOT-OUTPUT] mode=hot backend=native' in text
    hot_rows = [s for s in text.splitlines()
                if '[LATS-HOT]' in s and 'requests=' in s]
    hot_counts = {k: int(v) for k, v in re.findall(
        r'(\w+)=(\d+)', hot_rows[-1])} if hot_rows else {}
    cold = re.search(r'HOTNESS_COLD_NS (\d+)', guest)
    result = dict(mode=args.mode, aot=args.aot, returncode=rc,
                  quicktrans=args.quicktrans and args.mode != 'tu',
                  intopt=args.intopt,
                  cold_ns=int(cold[1]) if cold else None,
                  wall_seconds=time.monotonic() - start, counts=counts,
                  hot_counts=hot_counts,
                  aot_files={str(p.relative_to(cache)): p.stat().st_size
                             for p in cache.rglob('*') if p.is_file()
                             and p.name in ('sys-aot-core', 'sys-aot-user')})
    if read_only:
        result['aot_read_only'] = dict(accepted=not args.reject_cache,
                                       files_before=cache_before,
                                       files_after=cache_after)
    if args.check_native_phases:
        result['native_phases'] = require_native_phases(text)
        result['native_cache_shape'] = require_native_cache(
            cache / 'hot/sys-aot-user')
    if args.check_native_growth:
        result['native_growth'] = require_native_growth(text)
    if args.check_overlap_growth:
        result['overlap_growth'] = require_overlap_growth(text)
        if not read_only:
            result['overlap_saved'] = require_overlap_saved(
                cache / 'hot/sys-aot-user')
    if args.check_supplemental:
        result['supplemental_upgrade'] = require_supplemental(text)
    if coverage:
        result['aot_coverage'] = coverage
    if args.aot == 'hot' and args.budget_ns == 0 and not coverage and not read_only:
        assert not result['aot_files']
    if args.aot_entry_index:
        summaries = [json.loads(line[len('[AOT-PERF] '):])
                     for line in text.splitlines()
                     if line.startswith('[AOT-PERF] {"event":"entry_index_summary"')]
        assert len(summaries) == 1
        index_stats = summaries[0]
        if args.reload and args.aot_entry_index != 'off':
            assert 0 < index_stats['negatives'] < index_stats['checks']
            assert index_stats['shadow_misses'] == 0
        elif args.aot_entry_index == 'off':
            assert index_stats['checks'] == 0
        result['entry_index'] = {k: index_stats[k] for k in
                                 ('checks', 'negatives', 'shadow_misses')}
    (output / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result), flush=True)


if __name__ == '__main__':
    main()
