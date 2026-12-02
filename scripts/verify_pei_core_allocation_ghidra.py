#!/usr/bin/env python3
"""Reconcile the complete selected allocation function boundaries."""
import argparse
import json
from pathlib import Path
import re
from verify_soc_ghidra_audit import audit
from verify_pei_core_allocation import CORE, BASE, RANGES, FUNCTIONS, GET


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory',type=Path)
    p.add_argument('headless_log',type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'))
    a=p.parse_args()
    result=audit(a.inventory/'local-only/pe'/f'{CORE}.efi',a.headless_log,
                 CORE,BASE,RANGES,FUNCTIONS,a.llvm_library)
    seeds=[int(s,16) for s in re.findall(r'ALLOC_SEED\t([0-9a-f]+)',a.headless_log.read_text())]
    if seeds != [GET]:
        raise ValueError('unexpected service seed')
    result['table_seeded_entries']=[s-BASE for s in seeds]
    print(json.dumps(result,indent=2))

if __name__=='__main__':main()
