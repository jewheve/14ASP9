#!/usr/bin/env python3
"""Compare native Ghidra audit rows against reviewed original function ranges."""
import argparse
import json
from pathlib import Path
import re
from verify_apob_hob_build import BASE, SOC, RANGES, FUNCTIONS
from verify_apob_memory_map import check_llvm
from verify_spd_cache_read import code_ranges, need
from verify_pmf7 import pinned


def audit(path, log, digest, base, ranges, functions, llvm):
    image = pinned(path, digest)
    code = code_ranges(path, image, base, ranges)
    check_llvm(code, image, llvm, base)
    found = {}
    for match in re.finditer(r'APOB_AUDIT\t([0-9a-f]+)\t(\w+)\t([0-9a-f,]+)(?:\s|$)', log.read_text()):
        offset = int(match[1], 16) - base
        starts = [int(s, 16) for s in match[3].split(',')]
        need(offset in functions and offset not in found and len(set(starts)) == len(starts),
             'unexpected or duplicate Ghidra row')
        found[offset] = (match[2], set(starts))
    need(set(found) == set(functions), 'missing Ghidra region')
    seen, rows = set(), []
    for offset, stop in functions.items():
        status, starts = found[offset]
        need(status == 'decompiled' and not starts & seen and starts == {pc for pc in code if base+offset <= pc < base+stop},
             'per-function decompilation/boundary mismatch')
        seen.update(starts)
        rows.append({'entry': offset, 'instruction_starts': len(starts), 'decompiled': True})
    need(seen == set(code), 'incomplete function coverage')
    return {'image_sha256': digest, 'ghidra_version': '12.2', 'complete_decompilations': len(rows),
            'instruction_starts_agree_gnu_llvm_ghidra': len(seen), 'functions': rows,
            'scope': 'Native decompiler completion and exact function instruction boundaries; not pseudocode semantic proof.'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory', type=Path); p.add_argument('headless_log', type=Path)
    p.add_argument('--llvm-library', type=Path, default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'))
    a = p.parse_args()
    print(json.dumps(audit(a.inventory/'local-only/pe'/f'{SOC}.efi', a.headless_log, SOC, BASE, RANGES, FUNCTIONS, a.llvm_library), indent=2))

if __name__ == '__main__': main()
