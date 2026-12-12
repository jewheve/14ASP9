#!/usr/bin/env python3
"""Ensure REA rejects bad spans and byte witnesses, using staged inputs only."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from verify_stage57_rea_ranges import DIGEST, ROOT, inventory, read, require, run, stage_inputs


def main():
    parser = argparse.ArgumentParser()
    for name in ('checkout', 'work', 'fd'):
        parser.add_argument(name, type=Path)
    parser.add_argument('--llvm-library', type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp).resolve()
        stage_inputs(folder, args.checkout, args.work, args.fd)
        inventory(folder, args.llvm_library)
        shutil.copyfile(ROOT / 'scripts/stage57_rea_ranges.mjs', folder / 'run.mjs')
        require(run(folder, 'memory')['targets'] == 1412, 'unexpected positive control')
        checks = read(folder / 'checks.json')
        target = next(x for x in checks[DIGEST]['targets'] if x['instructions'])
        site = target['instructions'][0]
        ia32 = next(i for m in checks.values() for r in m['targets'] for i in r['instructions']
                    if i[2] == 'ia32_preferred_va_operand')
        win = checks[DIGEST]['windows'][0]
        sections = next(m['sections'] for m in read(folder / 'pe.json') if m['sha256'] == DIGEST)
        text = next(s for s in sections if s['executable'])
        tail = text['rva'] + text['virtual_size']
        require(text['virtual_size'] < text['raw_size'], 'no tail to test')
        mutations = [
            (target, 'pe_offset', target['pe_offset']+1, 'REA span mismatch'),
            (site, 3, site[3]+1, 'REA span mismatch'),
            (ia32, 3, ia32[3]+1, 'REA span mismatch'),
            (site, 1, site[0]+1, 'missing reference bytes'),
            (ia32, 1, ia32[0]+1, 'missing reference bytes'),
            (win, 'sha256', '0'*64, 'Expected values'),
            (win, 'rva', [tail-1, tail+1], 'REA span mismatch'),
        ]
        for obj, key, value, reason in mutations:
            before = obj[key]
            obj[key] = value
            # For the boundary test, keep the raw offset correct.
            baseline = win['pe_offset']
            if key == 'rva':
                win['pe_offset'] = text['file_offset'] + text['virtual_size']-1
            (folder / 'checks.json').write_text(json.dumps(checks))
            proc = subprocess.run(['node', '--permission', '--allow-fs-read=' + str(folder),
                                   'run.mjs', 'memory'], cwd=folder, env={'PATH': os.environ['PATH']},
                                  capture_output=True, timeout=90)
            require(proc.returncode == 1 and b'ERR_ASSERTION' in proc.stderr and not proc.stdout
                    and reason.encode() in proc.stderr, f'unexpected outcome for {key}')
            obj[key] = before
            win['pe_offset'] = baseline
    print(f'PASS: {len(mutations)} rejected mapping and reference mutations')


if __name__ == '__main__':
    main()
