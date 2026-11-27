#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Apply the system emitter changes to pinned sources inside the build tree."""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

patch = Path(sys.argv[1]).resolve()
output, inputs = (Path(x).resolve() for x in sys.argv[2:4]), sys.argv[4:]
output, include_dir = output
include_dir.mkdir(exist_ok=True)
relative = Path('src/emitter/fast_translator')
with tempfile.TemporaryDirectory(prefix='.quicktrans-overlay-',
                                 dir=str(output.parent)) as temp:
    work = Path(temp)
    (work / relative).mkdir(parents=True)
    for name in inputs:
        source = Path(name)
        shutil.copyfile(source, work / relative / source.name)
    subprocess.run(['git', 'apply', '--whitespace=nowarn', str(patch)],
                   cwd=str(work), check=True)
    for name in inputs:
        source = work / relative / Path(name).name
        if source.name == 'fast-translator.c':
            target = output
        else:
            target = include_dir / source.name
        shutil.copyfile(source, target)
