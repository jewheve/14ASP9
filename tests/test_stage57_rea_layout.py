#!/usr/bin/env python3
"""Negative tests for the isolated REA layout driver and the two stream package joins."""
import argparse
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
from verify_stage57_rea_layout import (BROWSER, DB, DRIVER, METRO, ROOT, framing, make_checks,
                                       read, require, run, stage_inputs)
from test_stage57_raid_routing import reject


def main():
    parser = argparse.ArgumentParser()
    for arg in ('checkout', 'work', 'fd'):
        parser.add_argument(arg, type=Path)
    parser.add_argument('--llvm-library', type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp).resolve()
        stage_inputs(folder, args.checkout, args.work, args.fd)
        make_checks(folder, args.work, args.llvm_library)
        require(run(folder, 'memory') == read(ROOT/'verification/stage57-rea-layout.json')['rea'],
                'positive control')
        path = folder/'checks.json'
        c = read(path)
        main_bytes = (folder/'decoded-main.bin').read_bytes()
        catalog = [x for x in read(DB/'packages.json') if not x.get('module')]
        framing(main_bytes, c['parent'], catalog)
        count = 0
        for i in (0, 1):
            for key, value, reason in (('module', DRIVER, 'stream package identity'),
                                       ('offset', 1, 'stream package identity'),
                                       ('defined_ids', 99, 'package catalog'),
                                       ('sha256', '', 'package catalog')):
                changed = deepcopy(catalog)
                changed[i][key] = value
                reject(lambda: framing(main_bytes, c['parent'], changed), reason)
                count += 1
        layout = c['layout']
        cases = [
            (c['parent'], 'guid', '', 'parent GUID'), (c['parent'], 'length', 1, 'parent span'),
            (c['parent'], 'sha256', '', 'parent span'),
            (c['ids'], 'zh-CN', list(range(1, 13)), 'string positions'),
            (c, 'layout_buffer_length', 0, 'layout buffer'),
            (c, 'list_length', c['list_length']+45, 'list size'),
            (c, 'list_sha256', '', 'list digest'),
            (layout[BROWSER], 'sha256', layout[METRO]['sha256'], 'module hash'),
            (layout[DRIVER]['guids'][1], 0, '', 'GUID value'),
            (c['raid']['ranges'][0], 'pe_offset', 1, 'window span'),
            (c['raid']['data'][0], 'sha256', '', 'RAID data'),
        ]
        for part in c['parts']:
            cases.append((part, 'offset', part['offset']+1, 'package identity'))
        for module in layout.values():
            cases.append((module['ranges'][0], 'sha256', '', 'window span'))
            cases.append((module['guids'][0][2], 0, 0x644, 'GUID LEA'))
        for item, key, replacement, message in cases:
            old = item[key]
            item[key] = replacement
            path.write_text(json.dumps(c))
            item[key] = old
            result = subprocess.run(['node', '--permission', '--allow-fs-read='+str(folder),
                                     'run.mjs', 'memory'], cwd=folder, env={'PATH': os.environ['PATH']},
                                    capture_output=True, timeout=90)
            require(result.returncode == 1 and not result.stdout and b'ERR_ASSERTION' in result.stderr
                    and message.encode() in result.stderr, 'wrong rejection: '+message)
            count += 1
    print(f'PASS: {count} RAW, package, GUID, list and module mutations rejected')


if __name__ == '__main__':
    main()
