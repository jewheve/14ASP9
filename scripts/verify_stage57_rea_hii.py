#!/usr/bin/env python3
"""Compare the HII catalog, a fresh IFR walk and REA-resolved PE data offline."""
import argparse
import json
from pathlib import Path
import shutil
import tempfile

from dependency_xrefs import locate
from setup_ifr_map import walk_ifr
from verify_setup_map import require
from verify_stage57_raid import DB, DIGEST, MODULE, ROOT, read, sha, unique
from verify_stage57_rea import MANIFEST, run, stage_inputs
from verify_stage57_rea_ranges import CATALOG

TABLES = ('modules', 'hii-containers', 'packages', 'formsets', 'forms',
          'varstores', 'questions', 'conditions')


def make_checks(folder):
    hashes = {n: sha((DB / (n+'.json')).read_bytes()) for n in TABLES}
    require(hashes['modules'] == CATALOG['modules'], 'module input')
    tables = {n: read(DB / (n+'.json')) for n in TABLES}
    modules = unique(tables.pop('modules'), 'id')
    inventory = unique(read(folder / 'pe.json'), 'sha256')
    main = (folder / 'decoded-main.bin').read_bytes()
    packages = unique(tables.pop('packages'), 'id')
    containers = tables.pop('hii-containers')
    unique(containers, 'id')
    used, linked = {}, set()
    for c in containers:
        m = modules[c['module']]
        image = inventory[m['sha256']]
        require(m['stream'] == c['stream'] == 'decoded-main' and all(
            m[k] == image[k] for k in ('stream', 'offset', 'length', 'sections', 'image_base')),
            'module mismatch')
        used[m['id']] = m['sha256']
        c['pe_offset'] = c['offset']-m['offset']
        _, c['rva'], _ = locate(m, c['pe_offset'], c['length'])
        require(c['rva'] is not None, 'section mapping')
        for key in c['packages']:
            p = packages[key]
            require(key not in linked and p['module'] == c['module'] and p['stream'] == c['stream']
                    and p['pe_offset']+m['offset'] == p['offset'], 'package ownership')
            linked.add(key)
            if p['type'] == 'forms':
                rows, _ = walk_ifr(main, p['offset']+4, p['offset']+p['length'])
                require(len(rows) == p['opcode_count'], 'IFR count')
                p['walk'] = [[at, op, len(raw), scoped, len(outer)]
                             for at, op, scoped, raw, outer in rows]
    outside = sorted(packages.keys()-linked)
    require(outside == ['HS:decoded-main:87a442', 'HS:decoded-main:87a720'], 'non-PE set')
    for key in outside:
        p = packages.pop(key)
        require(not p.get('module') and p['type'] == 'strings' and p['stream'] == 'decoded-main'
                and sha(main[p['offset']:p['offset']+p['length']]) == p['sha256'], 'non-PE strings')
    records = {}
    for name, items in tables.items():
        unique(items, 'id')
        for row in items:
            require(row['package'] in packages and row['offset'] not in records, 'IFR ownership')
            records[row['offset']] = row
    report = ROOT / 'verification/stage57-raid-selection.json'
    raid = read(report)
    require(raid['module'] == MODULE and raid['sha256'] == used[MODULE] == DIGEST, 'RAID identity')
    windows = raid['native']['ranges']
    checks = dict(used=used, containers=containers, packages=packages, records=records,
                  raid=MODULE, windows=windows)
    (folder / 'hii.json').write_text(json.dumps(checks))
    shutil.copyfile(ROOT / 'scripts/stage57_rea_hii.mjs', folder / 'run.mjs')
    return {'catalog_sha256': hashes, 'selection_sha256': sha(report.read_bytes()),
            'stream_only_string_packages': outside}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('checkout', 'work', 'fd'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp).resolve()
        stage_inputs(folder, args.checkout, args.work, args.fd)
        inputs = make_checks(folder)
        result = run(folder, 'native')
        require(result == run(folder, 'memory'), 'REA loader disagreement')
    print(json.dumps({'status': 'OFFLINE_TESTED', 'source_manifest_sha256': sha(MANIFEST.read_bytes()),
                      'scope': 'Static PE mappings, HII identities and enclosing scopes. No browser simulation.',
                      'matching_loaders': ['native', 'memory'], **inputs, 'rea': result}, indent=2))


if __name__ == '__main__':
    main()
