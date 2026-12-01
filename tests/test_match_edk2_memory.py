#!/usr/bin/env python3
"""Independent regex scan and COFF negative checks for stage 24."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import match_edk2_memory as m


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory', type=Path)
    p.add_argument('match_index', type=Path)
    a = p.parse_args()
    records = json.loads(m.pinned(a.inventory / 'pe.json', m.PE_INDEX))
    report = json.loads(a.match_index.read_bytes())
    with tempfile.TemporaryDirectory(prefix='edk2-negative-') as tmp:
        root = Path(tmp)
        routines = m.build('clang', root)
        original = (root / 'x64.obj').read_bytes()
        symbols, count = struct.unpack_from('<II', original, 8)
        first_external = next(symbols + i * 18 for i in range(count)
                              if original[symbols + i * 18 + 16] == 2)
        bad = {}
        for name, offset, fmt, value in (
            ('wrong_machine', 0, '<H', 0x14c),
            ('relocation_count', 20 + 3 * 40 + 32, '<H', 1),
            ('wrong_external_section', first_external + 12, '<h', -1),
            ('wrong_entry_offset', first_external + 8, '<I', 1),
        ):
            mutated = bytearray(original)
            struct.pack_into(fmt, mutated, offset, value)
            bad[name] = mutated
        bad['truncated_symbols'] = original[:-40]
        bad['truncated_header'] = original[:20]
        rejected = []
        for name, data in bad.items():
            try:
                m.coff_sections(data, 0x8664)
            except (ValueError, struct.error):
                rejected.append(name)
            else:
                raise ValueError('accepted malformed object: ' + name)
    hits = set()
    for row in records:
        data = m.pinned(a.inventory / 'local-only/pe' / (row['sha256'] + '.efi'), row['sha256'])
        for section in row['sections']:
            if not section['executable']:
                continue
            base = section['file_offset']
            size = min(section['raw_size'], section['virtual_size'] or section['raw_size'])
            for name, code in routines[row['machine']].items():
                for hit in re.finditer(b'(?=' + re.escape(code) + b')', data[base:base + size]):
                    hits.add((row['sha256'], 'InternalMem' + name, base + hit.start(),
                              section['rva'] + hit.start(), len(code)))
    expected = {(h['image_sha256'], h['symbol'], h['file_offset'], h['rva'], h['length'])
                for h in report['hits']}
    if hits != expected or len(hits) != len(report['hits']):
        raise ValueError('independent scan differs')
    print(json.dumps({'exact_coordinate_matches': len(hits), 'negative_cases_rejected': rejected,
                      'scope': 'independent regex search, shared pinned inventory and assembled code; malformed COFF tests, not firmware execution'}, indent=2))


if __name__ == '__main__':
    main()
