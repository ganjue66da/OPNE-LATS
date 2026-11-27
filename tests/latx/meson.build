# SPDX-FileCopyrightText: 2024-2026 LATS Project Authors
#
# SPDX-License-Identifier: GPL-2.0-only

if 'CONFIG_CAPSTONE_DIET' in config_host and 'CONFIG_LATX_DEBUG' not in config_host
  test_latx_ir1_decode = executable(
    'test-latx-ir1-decode',
    files('../unit/test-latx-ir1-decode.c') + genh,
    include_directories: include_directories('../..'),
    dependencies: [glib, qemuutil, capStone],
    build_by_default: false,
  )
  test('test-latx-ir1-decode', test_latx_ir1_decode,
       suite: ['unit', 'latx-decode'], timeout: 30)

  executable(
    'bench-latx-ir1-hot-fast',
    files('../unit/bench-latx-ir1-hot-fast.c') + genh,
    include_directories: include_directories('../..'),
    dependencies: [glib, qemuutil, capStone],
    build_by_default: false,
  )
endif

test_latx_scalar_compare_decode = executable(
  'test-latx-scalar-compare-decode',
  files('../unit/test-latx-scalar-compare-decode.c') + genh,
  include_directories: include_directories('../..'),
  dependencies: [glib, qemuutil, capStone],
  build_by_default: false,
)
test('test-latx-scalar-compare-decode', test_latx_scalar_compare_decode,
     suite: ['unit', 'latx-decode'], timeout: 30)

if targetos == 'linux' and 'CONFIG_LATX_OPT_BQL' in config_host
  test_qemu_cond_bql = executable(
    'test-qemu-cond-bql',
    files('../unit/test-qemu-cond-bql.c') + genh,
    dependencies: [glib, qemuutil],
    link_args: ['-Wl,--wrap=pthread_spin_unlock'],
    build_by_default: false,
  )
  test('test-qemu-cond-bql', test_qemu_cond_bql,
       suite: ['unit', 'latx-thread'], timeout: 15)
endif

if have_system and 'CONFIG_LATX_TU' in config_host
  test('test-tb-collision-tu-pages', python,
       args: files('test-tb-collision-tu-pages.py'), suite: ['unit'])
endif

# The system-mode hotspot policy is independent of the execution backend.
hotness = executable('test-latx-hotness',
  files('../unit/test-latx-hotness.c', '../../target/i386/latx/hotness.c'),
  include_directories: include_directories('../../target/i386/latx/include'),
  build_by_default: false)
test('test-latx-hotness', hotness, suite: ['unit', 'latx-hotness'], timeout: 30)

hot_code = executable('test-latx-hot-code', files('../unit/test-latx-hot-code.c'),
  include_directories: include_directories('../../target/i386/latx/include'),
  build_by_default: false)
test('test-latx-hot-code', hot_code, suite: ['unit', 'latx-hotness'], timeout: 30)

# Execute the production tiering boundaries without starting a guest VM.
foreach case : ['test-cold-flags', 'test-counter-dispatch',
                'test-tier-link', 'test-tier-admission', 'test-run-spec', 'test-graph-frequency', 'test-counter-unwind',
                'test-live-successor', 'test-outline-check', 'test-outline-offset',
                'test-hot-fallthrough', 'test-sampling-window', 'test-sampling-admission',
                'test-external-direct-jump']
  test(case, python, args: files('../tcg/i386/latx-hotness/' + case + '.py'),
       suite: ['unit', 'latx-hotness'], timeout: 30)
endforeach
