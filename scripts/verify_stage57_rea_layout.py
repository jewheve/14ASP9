#!/usr/bin/env python3
"""Connect two stream-only HII strings packages to a RAW reader and two consumers."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
from uuid import UUID

from hii_string_inventory import scan
from setup_code_xrefs import SCAN_CODE
from verify_setup_map import decode_windows, require
from verify_stage57_raid import DB, DIGEST, MODULE, ROOT, read, sha, unique
from verify_stage57_raid_routing import check, rip
from verify_stage57_rea import MANIFEST, run, stage_inputs
from verify_stage57_rea_ranges import CATALOG

DRIVER, BROWSER, METRO = ('PE:decoded-main:'+x for x in ('87b26c', '87d168', '8c8be4'))
FILE = '0e8b5f41-6845-484d-8d53-efa3174d0a0c'
LAYOUT = '27f4ffbe-6c7f-4814-b27d-a165b36e3d9c'
LIST = 'a7958683-3242-4963-b642-a7c977343fd4'
DATABASE = 'ef9fc172-a1b2-4693-b327-6d32fc416042'
FV2 = '220e73b6-6bdb-4413-8405-b974b108619a'
STRING = '0fd96974-23aa-4cdc-b9cb-98d17750322a'
IMAGE = '31a6406a-6bdf-4e46-b2a2-ebaa89c40920'
WINDOWS = {
    DRIVER: [(0x260, 0x29c), (0x2a0, 0x2bd), (0x2e0, 0x366), (0x368, 0x392),
             (0x644, 0x972), (0x974, 0xa31), (0xa90, 0xaf1), (0x1734, 0x1895)],
    BROWSER: [(0x5f0, 0x606), (0x65d, 0x67a), (0x2a888, 0x2a9f8),
              (0x2b73a, 0x2b77e), (0x2c0b3, 0x2c158), (0x2c650, 0x2c8a9), (0x2ea9a, 0x2eb2e)],
    METRO: [(0x69d, 0x6b3), (0x70a, 0x727), (0x22d5, 0x2314), (0xeb3d, 0xebaf),
            (0x2e57c, 0x2e70f), (0x2f906, 0x2f945), (0x30654, 0x306d6),
            (0x30e13, 0x30eb5), (0x31334, 0x31587), (0x33042, 0x330d2)],
}
# GUID, PE RVA and RIP-relative LEAs. Keep list identity separate from protocol and file.
REFERENCES = {
    DRIVER: [(FILE, 0x1a10, [0x708]), (FV2, 0x1930, [0x68e, 0x6e6]),
             (DATABASE, 0x1980, [0x352, 0x9aa, 0x176c]),
             (LAYOUT, 0x1910, [0x304, 0x9c9]), (LIST, 0x1a20, [0xa04])],
    BROWSER: [(LAYOUT, 0x36de8, [0x2b748, 0x2c0c0, 0x2c65d, 0x2eaa7]),
              (STRING, 0x37008, [0x5f9]), (IMAGE, 0x36fa8, [0x66d])],
    METRO: [(LAYOUT, 0x38440, [0x22e5, 0xeb6f, 0x2f914, 0x306ae, 0x30e20, 0x31341, 0x3304f]),
            (STRING, 0x237d30, [0x6a6]), (IMAGE, 0x237cd0, [0x71a, 0xeb4b])],
}
CALLS = {
    DRIVER: {0x2e6: 0x368, 0x359: 0xa90, 0x79d: 0x260, 0x7b8: 0x260,
             0x801: 0x2a0, 0x888: 0x2a0, 0x908: 0x260, 0x924: 0x260,
             0x98f: 0x644, 0xa10: 0x1734, 0x1817: 0x260, 0x184d: 0x260},
    BROWSER: {**dict.fromkeys((0x2b771, 0x2c0f7, 0x2c7ca, 0x2c80c), 0x2a888), 0x2eb08: 0x2db78},
    METRO: {**dict.fromkeys((0x2309, 0x2f93a, 0x30e54, 0x314ab, 0x314ea), 0x2e57c),
            0x330b0: 0x320f8},
}
OPS = {
    DRIVER: {
        0x2eb: 'mov ecx,0x38', 0x322: 'call QWORD PTR [r10+0x148]',
        0x373: 'mov rax,QWORD PTR [rdx+0x60]', 0x6b4: 'call QWORD PTR [rax+0x138]',
        0x6f1: 'call QWORD PTR [rax+0x98]', 0x700: 'xor r9d,r9d',
        0x713: 'mov r8b,0x19', 0x72b: 'call QWORD PTR [rax+0x18]', 0x731: 'jns 0x745',
        0x74d: 'cmp rax,0xc', 0x757: 'cmp BYTE PTR [rbx+0x3],0xe0',
        0x763: 'mov r14d,0xffffff', 0x76c: 'add edx,0x4', 0x784: 'mov QWORD PTR [rsi],rax',
        0x7da: 'cmp BYTE PTR [rbx+0x3],0x6', 0x80f: 'add rbx,0xb',
        0x853: 'cmp BYTE PTR [rbx+0x3],0x4', 0x892: 'cmp BYTE PTR [rbx+0x3],0x4',
        0x8a2: 'add rdi,rax', 0x8b7: 'lea rdx,[rdi+rsi*1]', 0x8c0: 'add rdx,0x4',
        0x8d5: 'mov QWORD PTR [r12],rax', 0x997: 'js 0xa2b', 0x9ba: 'js 0xa2b',
        0x9d9: 'js 0xa2b', 0x9ec: 'mov QWORD PTR [rax+0x20],rcx',
        0x9fe: 'je 0xa2b', 0xa00: 'mov r8,QWORD PTR [rbp+0x28]',
        0xa0b: 'xor r9d,r9d', 0xa0e: 'xor edx,edx', 0xa1d: 'mov QWORD PTR [rdx+0x18],rax',
        0xaba: 'call QWORD PTR [rax+0x50]', 0xad1: 'call QWORD PTR [rax+0xa8]',
        0xae3: 'call QWORD PTR [rax+0x68]', 0x17c4: 'add ebx,0x18',
        0x17ec: 'mov DWORD PTR [rax+0x10],ebx', 0x17ef: 'lea rbx,[rax+0x14]',
        0x1803: 'sub eax,0x4', 0x1864: 'call QWORD PTR [rax]', 0x1874: 'cmovs rcx,r14',
        0x1882: 'mov rax,QWORD PTR [rbp-0x18]', 0x1888: 'xor eax,eax',
    },
    BROWSER: {
        0x2a91b: 'mov r8,rbp', 0x2a938: 'call QWORD PTR [rax+0x8]',
        0x2a93b: 'movabs rcx,0x8000000000000005', 0x2a985: 'call QWORD PTR [r10+0x8]',
        0x2c14d: 'mov rdx,QWORD PTR [rdx+0x18]', 0x2c151: 'call QWORD PTR [rax+0x8]',
        0x2c883: 'mov rdx,QWORD PTR [rdx+0x18]', 0x2c887: 'call QWORD PTR [r10+0x8]',
        0x2c890: 'js 0x2c898', 0x2c89f: 'mov QWORD PTR [rbx+0x28],rcx',
        0x2eaeb: 'mov rcx,QWORD PTR [rax+0x20]', 0x2eb1a: 'mov QWORD PTR [rcx+0x28],rax',
        0x2eb26: 'mov QWORD PTR [rcx+0x30],rax',
    },
    METRO: {
        0x2e611: 'mov r8,r15', 0x2e62e: 'call QWORD PTR [rax+0x8]',
        0x2e631: 'movabs rcx,0x8000000000000005', 0x2e696: 'call QWORD PTR [rax+0x8]',
        0x30eaa: 'mov rdx,QWORD PTR [rdx+0x18]', 0x30eae: 'call QWORD PTR [rax+0x8]',
        0xeb8e: 'mov rbx,QWORD PTR [rax+0x18]', 0xeba3: 'mov rdx,rbx',
        0xeba9: 'call QWORD PTR [rax+0x8]', 0x306cc: 'mov rdi,QWORD PTR [rax+0x30]',
        0x31561: 'mov rdx,QWORD PTR [rdx+0x18]', 0x31565: 'call QWORD PTR [r10+0x8]',
        0x3156e: 'js 0x31576', 0x3157d: 'mov QWORD PTR [rbx+0x28],rcx',
        0x33093: 'mov rcx,QWORD PTR [rax+0x20]', 0x330c2: 'mov QWORD PTR [rcx+0x28],rax',
        0x330ce: 'mov QWORD PTR [rcx+0x30],rax',
    },
}
SLOTS = {
    DRIVER: {0x346: 0x974, 0x38b: 0x1ab0, 0x1834: 0x1a88},
    BROWSER: {0x5f0: 0x3a108, 0x2a92e: 0x3a108, 0x2a95c: 0x3a108,
              0x664: 0x3a0f8, 0x2c13e: 0x3a0f8, 0x2c874: 0x3a0f8},
    METRO: {0x69d: 0x25b418, 0x2e624: 0x25b418, 0x2e681: 0x25b418,
            0x711: 0x25b400, 0x30e9b: 0x25b400, 0x31552: 0x25b400},
}


def trace(work, library, modules):
    notes = read(DB/'stage57/layout-review.json')
    require([n['id'] for n in notes] == ['S57-LAYOUT-'+s for s in
            ('RAW', 'REGISTER', 'BROWSER', 'METRO')] and
            [n['module'] for n in notes] == [DRIVER, DRIVER, BROWSER, METRO], 'review scope')
    checks = {}
    for key, windows in WINDOWS.items():
        m = modules[key]
        path = work / 'inventory/local-only/pe' / (m['sha256']+'.efi')
        pe = path.read_bytes()
        tests = {'id': 'S57-LAYOUT', 'locations': [{'module': key, 'windows': windows}],
                 'data_checks': [dict(module=key, rva=a, guid=g) for g, a, _ in REFERENCES[key]],
                 'call_checks': [dict(module=key, rva=p, target_rva=t) for p, t in CALLS[key].items()]}
        result, = decode_windows(work, [tests], modules, library)
        ranges = result['locations'][0]['ranges']
        require([(r['pe_offset'], r['rva'][1]) for r in ranges] == windows and
                all(r['pe_offset'] == r['rva'][0] for r in ranges), 'inexact window')
        code = {}
        proc = subprocess.run(['objdump', '-dw', '-Mintel', str(path)], capture_output=True,
                              check=True, text=True, timeout=60)
        for line in proc.stdout.splitlines():
            match = SCAN_CODE.match(line)
            if not match:
                continue
            pc = int(match[1], 16)
            if any(lo <= pc < hi for lo, hi in windows):
                code[pc] = pc+len(bytes.fromhex(match[2])), ' '.join(match[3].split('#')[0].split())
        for pc, op in OPS[key].items():
            check(code, pc, op)
        for pc, target in SLOTS[key].items():
            require(rip(code, pe, pc) == target, 'slot target')
        for guid, addr, sites in REFERENCES[key]:
            for pc in sites:
                require(code[pc][1].startswith('lea ') and rip(code, pe, pc) == addr, 'GUID target')
                if guid == LAYOUT and key != DRIVER:
                    call = pc+7
                    if code[call][1] == 'xor edx,edx':
                        call = code[call][0]
                    check(code, call, 'call QWORD PTR [rax+0x140]')
        for site, dst in CALLS[key].items():
            if dst in (0x2a888, 0x2e57c):
                check(code, site-4, 'mov rcx,QWORD PTR [rcx+0x18]')
        checks[key] = dict(sha256=m['sha256'], ranges=ranges, guids=REFERENCES[key],
                           calls=sorted(CALLS[key].items()), slots=sorted(SLOTS[key].items()))
        for note in notes:
            if note['module'] == key:
                require(note['sha256'] == m['sha256'] and note['module_name'] == m['name']
                        and note['status'] == 'NEEDS_REVIEW'
                        and note['package_ids'] == ['HS:decoded-main:87a442', 'HS:decoded-main:87a720']
                        and set(note['guids']) <= {g for g, _, _ in REFERENCES[key]}
                        and note['site_rva'] and set(note['site_rva']) <= code.keys(),
                        'unbound layout note')
    return checks


def framing(main, parent, catalog):
    start = parent['offset']+28
    end = parent['offset']+parent['length']
    require((start, end) == (0x5a0464, 0x87a814) and parent['guid'] == FILE and
            sha(main[start-28:end]) == parent['sha256'], 'FFS identity')
    rows = [r for r in catalog if r.get('ffs') == 'FFS:decoded-main:5a0448']
    require([r['offset'] for r in rows] == [0x87a442, 0x87a720] and
            all(not r.get('module') and r['type'] == 'strings' and
                r['stream'] == 'decoded-main' for r in rows), 'stream package identity')
    found = list(scan(main[rows[0]['offset']:end], rows[0]['offset']))
    require(len(found) == len(rows), 'string count')
    ids = {}
    for (rec, strings), expected in zip(found, rows):
        require(all(expected[k] == v for k, v in rec.items()), 'package catalog')
        ids[rec['language']] = sorted(strings)
    require(ids == {'en-US': list(range(1, 34)), 'zh-CN': [1, *range(4, 12), 14, 15, 16]},
            'string positions')
    parts = []
    for a, b, kind in ((start, 0x5d5f09, 0xe0), (0x5d5f09, 0x87a415, 6),
                       (0x87a442, 0x87a720, 4), (0x87a720, end, 4)):
        require(int.from_bytes(main[a:a+4], 'little') == kind << 24 | (b-a), 'package frame')
        parts.append(dict(offset=a, length=b-a, type=kind, sha256=sha(main[a:b])))
    data = main[0x5d5f09:0x87a415]+main[0x87a442:end]
    length = len(data)+24
    assembled = UUID(LIST).bytes_le+length.to_bytes(4, 'little')+data+bytes.fromhex('040000df')
    return dict(parent=parent, parts=parts, ids=ids, list_length=length,
                list_sha256=sha(assembled), layout_buffer_length=parts[0]['length']+4)


def make_checks(folder, work, library):
    require(sha((DB/'modules.json').read_bytes()) == CATALOG['modules'], 'module catalog')
    modules = unique(read(DB/'modules.json'), 'id')
    layout = trace(work, library, modules)
    parent, = [r for r in read(folder/'ffs.json') if r['stream'] == 'decoded-main'
               and r['offset'] == 0x5a0448]
    data = framing((folder/'decoded-main.bin').read_bytes(), parent, read(DB/'packages.json'))
    source = ROOT/'verification/stage57-raid-providers.json'
    provider = read(source)
    require(provider['module'] == MODULE and provider['sha256'] == DIGEST, 'provider identity')
    raid = dict(sha256=DIGEST, ranges=provider['native']['ranges'], data=provider['bindings']['data'])
    (folder/'checks.json').write_text(json.dumps(dict(**data, layout=layout, raid=raid)))
    shutil.copyfile(ROOT/'scripts/stage57_rea_layout.mjs', folder/'run.mjs')
    return dict(**data, layout=layout, provider_sha256=sha(source.read_bytes()),
                layout_instructions=sum(r['instruction_count'] for m in layout.values() for r in m['ranges']),
                packages_sha256=sha((DB/'packages.json').read_bytes()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('checkout', 'work', 'fd'):
        parser.add_argument(name, type=Path)
    parser.add_argument('--llvm-library', required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp).resolve()
        stage_inputs(folder, args.checkout, args.work, args.fd)
        checks = make_checks(folder, args.work, args.llvm_library)
        result = run(folder, 'native')
        require(result == run(folder, 'memory'), 'REA loader disagreement')
    print(json.dumps({'status': 'OFFLINE_TESTED', 'interpretation': 'NEEDS_REVIEW',
                      'scope': 'Static RAW framing, candidate registration and protocol users only.',
                      'source_manifest_sha256': sha(MANIFEST.read_bytes()),
                      'matching_loaders': ['native', 'memory'], **checks, 'rea': result}, indent=2))


if __name__ == '__main__':
    main()
