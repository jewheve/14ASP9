#!/usr/bin/env python3
"""Bind existing setup references and RAID windows to REA's declared file spans."""
import argparse
from collections import Counter
import json
from pathlib import Path
import shutil
import tempfile

from dependency_xrefs import rva_to_file
from setup_code_xrefs import LengthChecker
from verify_setup_map import require
from verify_stage57_raid import DB, DIGEST, MODULE, ROOT, read, sha, unique
from verify_stage57_rea import MANIFEST, run, stage_inputs

CATALOG = {'modules': 'c7dbd747e6a412f81910e30c01adacfceb4c9ecd22b9f665c2da782e269a9ad6',
           'xrefs': 'f20ddbd22ee30ab13c3e5deef6f40a2653b7c5f93a76dba24b968ff3db565742'}


def inventory(folder, library):
    for name, digest in CATALOG.items():
        require(sha((DB / (name + '.json')).read_bytes()) == digest, 'setup input ' + name)
    modules = unique(read(DB / 'modules.json'), 'id')
    images = unique(read(folder / 'pe.json'), 'sha256')
    require(len(modules) == len(images) == 489, 'PE count')
    checks = {}
    for key, m in modules.items():
        digest = m['sha256']
        require(key == f"PE:{m['stream']}:{m['offset']:x}" and digest not in checks
                and all(m[k] == images[digest][k] for k in
                        ('stream', 'offset', 'length', 'machine', 'image_base', 'sections')),
                'PE stream identity')
        checks[digest] = {'targets': [], 'windows': []}
    targets = read(DB / 'xrefs.json')
    unique(targets, 'id')
    starts, kinds, streams = set(), Counter(), {}
    decoder = LengthChecker(library)
    for row in targets:
        key = row['module']
        m = modules[key]
        require(rva_to_file(m, row['rva'], row['length']) == row['pe_offset'], 'xref target')
        check = dict(row, instructions=[])
        for pc, end, kind in row['instructions']:
            require((key, pc) not in starts and 1 <= end-pc <= 15, 'site scope')
            starts.add((key, pc))
            offset = rva_to_file(m, pc, end-pc)
            require(offset is not None, 'unmapped instruction')
            stream = m['stream']
            if stream not in streams:
                streams[stream] = (folder / (stream + '.bin')).read_bytes()
            pos = m['offset'] + offset
            decoded = decoder.decode_window(m['machine'], streams[stream][pos:pos+end-pc],
                                            m['image_base'] + pc)
            require(len(decoded) == 1, 'instruction extent')
            check['instructions'].append([pc, end, kind, offset])
            kinds[kind] += 1
        checks[m['sha256']]['targets'].append(check)

    counts = {}
    for name in ('selectors', 'routing', 'decisions'):
        report = read(ROOT / 'verification' / ('stage57-raid-' + name + '.json'))
        require(report['module'] == MODULE and report['sha256'] == DIGEST, 'RAID input')
        rows = report.get('native', report)['ranges']
        checks[DIGEST]['windows'].extend(rows)
        counts[name] = len(rows)
    (folder / 'checks.json').write_text(json.dumps(checks))
    return {'catalog_sha256': CATALOG, 'modules_with_targets': len({r['module'] for r in targets}),
            'unique_module_instruction_starts': len(starts), 'windows_by_report': counts,
            'targets': len(targets), 'witnesses': dict(kinds)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('checkout', 'work', 'fd'):
        parser.add_argument(name, type=Path)
    parser.add_argument('--llvm-library', type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp).resolve()
        stage_inputs(folder, args.checkout, args.work, args.fd)
        summary = inventory(folder, args.llvm_library)
        shutil.copyfile(ROOT / 'scripts/stage57_rea_ranges.mjs', folder / 'run.mjs')
        result = run(folder, 'native')
        require(result == run(folder, 'memory'), 'REA loader disagreement')
        require(result['images'] == result['entries'] == 489
                and result['targets'] == summary['targets']
                and result['raid_windows'] == sum(summary['windows_by_report'].values())
                and all(result[k] == v for k, v in summary['witnesses'].items()), 'span totals')
    print(json.dumps({'status': 'OFFLINE_TESTED', 'source_manifest_sha256': sha(MANIFEST.read_bytes()),
                      'scope': 'Declared file spans, LLVM lengths and in-instruction byte witnesses only.',
                      'matching_loaders': ['native', 'memory'], 'setup': summary, 'rea': result}, indent=2))


if __name__ == '__main__':
    main()
