#!/usr/bin/env python3
"""Check rejection reasons on disposable REA HII inputs, after a positive control."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from verify_stage57_rea_hii import ROOT, make_checks, read, require, run, stage_inputs


def main():
    parser = argparse.ArgumentParser()
    for key in ('checkout', 'work', 'fd'):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp).resolve()
        stage_inputs(folder, args.checkout, args.work, args.fd)
        make_checks(folder)
        require(run(folder, 'memory') == read(ROOT / 'verification/stage57-rea-hii.json')['rea'],
                'changed HII positive control')
        path = folder / 'hii.json'
        checks = read(path)
        records = checks['records']
        pkg = checks['packages']['HF:decoded-main:e583c4']
        container = next(c for c in checks['containers'] if pkg['id'] in c['packages'])
        question = records[str(0xe59c97)]
        cond = records[str(0xe59c8f)]
        win = checks['windows'][0]
        mutations = [
            (container, 'pe_offset', container['pe_offset']+1, 'HII mapping'),
            (container, 'sha256', '0'*64, 'container digest'),
            (pkg, 'offset', pkg['offset']+1, 'package position'),
            (pkg, 'sha256', '0'*64, 'package digest'),
            (pkg['walk'][1], 4, 999, 'IFR walk'),
            (records[str(0xe583c8)], 'guid', '', 'GUID identity'),
            (records[str(0xe58443)], 'guid', '', 'GUID identity'),
            (question, 'conditions', question['conditions'][::-1], 'condition chain'),
            (question, 'varstore_info', 338, 'question header'),
            (question, 'form', None, 'form scope'),
            (question, 'id', 'Q:decoded-main:e59cbf', 'record identity'),
            (cond, 'body_end', cond['body_end']-2, 'condition end'),
            (win, 'sha256', '0'*64, 'selection window'),
        ]
        for item, key, replacement, message in mutations:
            old = item[key]
            item[key] = replacement
            path.write_text(json.dumps(checks))
            item[key] = old
            result = subprocess.run(['node', '--permission', '--allow-fs-read='+str(folder),
                                     'run.mjs', 'memory'], cwd=folder, env={'PATH': os.environ['PATH']},
                                    capture_output=True, timeout=90)
            require(result.returncode == 1 and not result.stdout and b'ERR_ASSERTION' in result.stderr
                    and message.encode() in result.stderr, 'unexpected HII outcome: '+message)
    print(f'PASS: {len(mutations)} HII mapping, scope, identity and digest mutations rejected')


if __name__ == '__main__':
    main()
