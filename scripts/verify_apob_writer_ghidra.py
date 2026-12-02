#!/usr/bin/env python3
"""Compare a local Ghidra audit with the pinned GNU/LLVM writer ranges."""
import argparse
import json
from pathlib import Path
import re

from verify_apob_writer import BASE, RANGES, SOC, code_ranges, pinned, need

FUNCTIONS = {0x1484: 0x1607, 0xc46: 0xc75, 0x5686: 0x56bb,
             0x11a7: 0x11e0, 0xa6d: 0xa9b, 0xa9b: 0xace, 0x9f2: 0xa16}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory', type=Path)
    p.add_argument('local_headless_log', type=Path)
    a = p.parse_args()
    pe = a.inventory / 'local-only/pe' / (SOC + '.efi')
    image = pinned(pe, SOC)
    code = code_ranges(pe, image, BASE, RANGES)
    found = {}
    for match in re.finditer(r'APOB_AUDIT\t([0-9a-f]+)\t(\w+)\t([0-9a-f,]+)(?:\s|$)',
                             a.local_headless_log.read_text()):
        entry = int(match[1], 16) - BASE
        need(entry not in found and entry in FUNCTIONS, 'duplicate or unexpected function')
        starts = [int(s, 16) for s in match[3].split(',')]
        need(len(set(starts)) == len(starts), 'duplicate instruction start')
        found[entry] = (match[2], set(starts))
    need(set(found) == set(FUNCTIONS), 'missing Ghidra audit rows')
    rows = []
    seen = set()
    for entry in FUNCTIONS:
        result, starts = found[entry]
        need(result == 'decompiled' and not starts & seen and BASE + entry in starts,
             'Ghidra decompilation or function boundary mismatch')
        expected = {pc for pc in code if BASE + entry <= pc < BASE + FUNCTIONS[entry]}
        need(starts == expected, 'per-function Ghidra/GNU boundary disagreement')
        seen.update(starts)
        rows.append({'entry': entry, 'instruction_starts': len(starts), 'decompiled': True})
    need(seen == set(code), 'Ghidra and GNU boundaries disagree')
    print(json.dumps({'image_sha256': SOC, 'ghidra_version': '12.2 (observed local install)',
                     'complete_decompilations': len(rows), 'instruction_starts_agree': len(seen),
                     'functions': rows, 'scope': 'Native Ghidra batch audit; function discovery and decompiler completion, not semantic decompiler proof.'}, indent=2))


if __name__ == '__main__':
    main()
