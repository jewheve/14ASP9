#!/usr/bin/env python3
"""Negative tests for the pinned REA source replay. Only private staged copies change."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from verify_stage57_rea import MANIFEST, read, require, stage_inputs


def main():
    parser = argparse.ArgumentParser()
    for name in ('checkout', 'work', 'fd'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp).resolve()
        folder = base / 'pass'
        folder.mkdir()
        stage_inputs(folder, args.checkout, args.work, args.fd)
        first = next(iter(read(MANIFEST)['files_sha256']))
        corrupt = base / 'untrusted' / first
        corrupt.parent.mkdir(parents=True)
        corrupt.write_text('// wrong revision')
        try:
            stage_inputs(base / 'blocked', base / 'untrusted', args.work, args.fd)
        except ValueError as exc:
            require('REA source mismatch' in str(exc), 'unexpected source check')
        else:
            raise ValueError('modified REA source admitted')
        # Bypass only the test fixture's initial inventory hash check by changing
        # its staged copy, so both subsequent comparison paths are exercised.
        mutations = [('ffs', 'offset'), ('pe', 'entry_file_offset'), ('pe', 'machine'),
                     ('pe', 'section'), ('pe', 'offset')]
        for name, field in mutations:
            path = folder / (name + '.json')
            raw = path.read_bytes()
            data = json.loads(raw)
            if field == 'section':
                data[0]['sections'][0]['rva'] += 1
            else:
                data[0][field] += 1
            path.write_text(json.dumps(data))
            try:
                proc = subprocess.run(['node', '--permission', '--allow-fs-read=' + str(folder),
                                       'run.mjs', 'memory'], cwd=folder, env={'PATH': os.environ['PATH']},
                                      capture_output=True, timeout=90)
                require(proc.returncode == 1 and b'ERR_ASSERTION' in proc.stderr and not proc.stdout,
                        'wrong rejection for ' + field)
            finally:
                path.write_bytes(raw)
    print(f'PASS: {len(mutations)+1} rejected REA source or inventory mutations')


if __name__ == '__main__':
    main()
