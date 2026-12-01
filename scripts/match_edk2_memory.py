#!/usr/bin/env python3
"""Assemble licensed EDK II memory routines for COFF and find exact PE matches.

No execution of target code. A linear-sweep call seed is corroboration, not
proof of reachability or the original library version.
"""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ROOT / 'src/bios/libraries/edk2-repstr'
PE_INDEX = 'e8ff8bb588a9502713d3802ce3b1802d238d890d65becda73ee31f2c02f52546'
SEED_INDEX = 'f697cb6903dc780f8f375cef527efb2495a342c7f3d1ffdad5732431544bdff2'
NAMES = ('ZeroMem', 'CopyMem', 'CompareMem', 'SetMem', 'SetMem16', 'SetMem32',
         'SetMem64', 'ScanMem8', 'ScanMem16', 'ScanMem32', 'ScanMem64', 'IsZeroBuffer')
TARGETS = {'x64': (0x8664, 'x86_64-pc-windows-msvc'),
           'ia32': (0x14c, 'i686-pc-windows-msvc')}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path, expected):
    data = path.read_bytes()
    if sha(data) != expected:
        raise ValueError(f'hash mismatch: {path.name}')
    return data


def coff_sections(data, machine):
    """Accept the specific reloc-free one-routine-per-section object format."""
    actual, count, _, symoff, symcount, optional_size, _ = struct.unpack_from('<HHIIIHH', data)
    if actual != machine or optional_size != 0 or 20 + count * 40 > len(data):
        raise ValueError('unexpected COFF header')
    result, section_numbers = {}, {}
    for index in range(count):
        start = 20 + index * 40
        name, _, _, size, offset, _, _, reloc, _, flags = struct.unpack_from('<8sIIIIIIHHI', data, start)
        if not name.startswith(b'.text$'):
            if size:
                raise ValueError('unexpected nonempty COFF section')
            continue
        key = int(name[6:].decode('ascii'))
        if (key in result or reloc or not flags & 0x20 or not size
                or offset < 20 + count * 40 or offset + size > len(data)):
            raise ValueError('unexpected routine section')
        result[key] = data[offset:offset + size]
        section_numbers[key] = index + 1
    if sorted(result) != list(range(1, len(NAMES) + 1)):
        raise ValueError('missing routine section')
    end = symoff + 18 * symcount
    if symoff < 20 + count * 40 or end + 4 > len(data):
        raise ValueError('invalid COFF symbol table')
    strings_size, = struct.unpack_from('<I', data, end)
    if strings_size < 4 or end + strings_size > len(data):
        raise ValueError('invalid COFF string table')
    strings = data[end:end + strings_size]
    symbols = {}
    i = 0
    while i < symcount:
        raw, value, section, _, storage, aux = struct.unpack_from('<8sIhHBB', data, symoff + 18 * i)
        if i + 1 + aux > symcount:
            raise ValueError('invalid auxiliary symbol count')
        if storage == 2:
            if raw[:4] == b'\0' * 4:
                offset, = struct.unpack_from('<I', raw, 4)
                stop = strings.find(b'\0', offset)
                if not 4 <= offset < stop:
                    raise ValueError('invalid symbol name')
                name = strings[offset:stop].decode('ascii')
            else:
                name = raw.rstrip(b'\0').decode('ascii')
            if name in symbols:
                raise ValueError('duplicate external symbol')
            symbols[name] = (section, value)
        i += 1 + aux
    prefix = '_' if machine == 0x14c else ''
    expected = {prefix + 'InternalMem' + name: (section_numbers[i], 0)
                for i, name in enumerate(NAMES, 1)}
    if symbols != expected:
        raise ValueError('unexpected external symbols or entry offsets')
    return {name: result[i] for i, name in enumerate(NAMES, 1)}


def build(clang, directory):
    result = {}
    for arch, (machine, target) in TARGETS.items():
        source = SOURCES / (arch + '.S')
        output = directory / (arch + '.obj')
        subprocess.run([clang, '--target=' + target, '-c', str(source), '-o', str(output)],
                       check=True, timeout=30)
        result[machine] = coff_sections(output.read_bytes(), machine)
    return result


def scan(inventory, routines, seeds):
    records = json.loads(pinned(inventory / 'pe.json', PE_INDEX))
    seed_index = {}
    if seeds is not None:
        data = json.loads(pinned(seeds, SEED_INDEX))
        for image in data['images']:
            h = image['sha256']
            if h in seed_index:
                raise ValueError('duplicate seed image')
            seed_index[h] = {r['rva'] for r in image['seeds']
                             if r['matched_boundary'] and 'direct_call' in r['evidence']}
        if set(seed_index) != {r['sha256'] for r in records}:
            raise ValueError('seed image inventory differs')
    hits = []
    for row in records:
        h, machine = row['sha256'], row['machine']
        data = pinned(inventory / 'local-only/pe' / (h + '.efi'), h)
        if len(data) != row['length']:
            raise ValueError('PE size mismatch')
        for section in row['sections']:
            if not section['executable']:
                continue
            base = section['file_offset']
            size = min(section['raw_size'], section['virtual_size'] or section['raw_size'])
            if base + size > len(data):
                raise ValueError('section outside PE')
            payload = data[base:base + size]
            for name, code in routines[machine].items():
                offset = payload.find(code)
                while offset >= 0:
                    rva = section['rva'] + offset
                    hits.append(dict(image_sha256=h, module=row['name'], machine=machine,
                                     symbol='InternalMem' + name, rva=rva, file_offset=base + offset,
                                     length=len(code), direct_call_seed=rva in seed_index.get(h, set())))
                    offset = payload.find(code, offset + 1)
    # Exact matching is independent of seed metadata. Verify the total length
    # is not inflated by aliases or overlapping routine matches in one image.
    spans = collections.defaultdict(list)
    for hit in hits:
        start = hit['file_offset']
        spans[hit['image_sha256']].append((start, start + hit['length']))
    for intervals in spans.values():
        ordered = sorted(intervals)
        if any(a[1] > b[0] for a, b in zip(ordered, ordered[1:])):
            raise ValueError('overlapping matches require review')
    return records, hits


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory', type=Path)
    p.add_argument('output', type=Path, help='new local JSON file containing match coordinates')
    p.add_argument('--clang', default='clang')
    p.add_argument('--seeds', type=Path, help='optional stage7 dual-disassembler seed report')
    a = p.parse_args()
    if a.output.exists():
        p.error('output already exists')
    with tempfile.TemporaryDirectory(prefix='edk2-coff-') as tmp:
        routines = build(a.clang, Path(tmp))
        records, hits = scan(a.inventory, routines, a.seeds)
    report = {'pe_index_sha256': PE_INDEX, 'images_checked': len(records),
              'seed_report_sha256': sha(a.seeds.read_bytes()) if a.seeds else None,
              'source_sha256': {arch: sha((SOURCES / (arch + '.S')).read_bytes()) for arch in TARGETS},
              'clang_version': subprocess.check_output([a.clang, '--version'], text=True).splitlines()[0],
              'routines': {}, 'matched_images': len({h['image_sha256'] for h in hits}),
              'matched_instances': len(hits), 'matched_bytes': sum(h['length'] for h in hits),
              'direct_call_seed_matches': sum(h['direct_call_seed'] for h in hits),
              'scope': 'exact relocation-free COFF routine bytes in executable PE sections; optional historical dual-disassembler seeds; not source-text identity, target firmware link or whole-firmware equivalence'}
    for arch, (machine, _) in TARGETS.items():
        report['routines'][arch] = {}
        for name, code in routines[machine].items():
            match = [h for h in hits if h['machine'] == machine and h['symbol'] == 'InternalMem' + name]
            report['routines'][arch][name] = dict(length=len(code), sha256=sha(code),
                matches=len(match), images=len({h['image_sha256'] for h in match}),
                direct_call_seeds=sum(h['direct_call_seed'] for h in match))
    with a.output.open('x', encoding='utf-8') as f:
        json.dump({'summary': report, 'hits': hits}, f, indent=2)
        f.write('\n')
    report['match_index_sha256'] = sha(a.output.read_bytes())
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
