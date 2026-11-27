#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise the SPEC acceptance gate independently of VM execution."""
import importlib.util
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location('runner', Path(__file__).with_name('run-spec.py'))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class Acceptance(unittest.TestCase):
    def runs(self, slow=105):
        return [dict(repeat=i, mode=mode, benchmarks={'a': 100, 'b': value})
                for i in range(1, 4) for mode, value in
                (('tu', 100), ('tiered', slow))]

    def check(self, runs):
        return runner.summarize(runs, ['tu', 'tiered'], 3, 5)

    def test_boundary_and_median(self):
        data = self.runs()
        data[-1]['benchmarks']['b'] = 200  # Median tolerates one outlier.
        result = self.check(data)
        self.assertTrue(result['passed'], result)
        self.assertEqual(result['median_seconds']['tiered']['b'], 105)

    def test_no_averaging_away_a_failure(self):
        result = self.check(self.runs(106))
        self.assertFalse(result['passed'])
        self.assertTrue(any('b:' in f for f in result['failures']))

    def test_missing_benchmark_or_failed_run(self):
        for error in (False, True):
            data = self.runs(100)
            if error:
                data[-1]['error'] = 'guest failed'
            else:
                del data[-1]['benchmarks']['b']
            self.assertFalse(self.check(data)['passed'])

    def test_full_integer_workload_sets(self):
        for size in ('train', 'ref'):
            with self.subTest(size=size):
                expected = runner.expected_benchmarks(
                    ['-append', 'console=ttyS0 init=/home/ng/run.spec2k.sh '
                     f'{size} 1 int'], None)
                self.assertEqual(len(expected), 12)
                runner.check_benchmark_set(expected, expected)
                with self.assertRaisesRegex(ValueError, r'missing=.*197\.parser'):
                    runner.check_benchmark_set({'164.gzip'}, expected)
        self.assertEqual(runner.expected_benchmarks([], ['197.parser']),
                         {'197.parser'})
        with self.assertRaisesRegex(ValueError, 'specify --benchmark'):
            runner.expected_benchmarks([], None)

    def test_empty_comparison(self):
        self.assertFalse(self.check([])['passed'])


if __name__ == '__main__':
    unittest.main()
