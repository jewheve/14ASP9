#!/usr/bin/env python3
"""Reconcile all selected pool and related memory-service function instruction boundaries."""
import argparse
import json
from pathlib import Path
import re
from verify_soc_ghidra_audit import audit
from verify_pei_core_pool import CORE,BASE,RANGES,FUNCTIONS
from verify_pei_core_relocation import GET
from verify_spd_cache_read import need

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory',type=Path)
    p.add_argument('headless_log',type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'))
    a=p.parse_args()
    result=audit(a.inventory/'local-only/pe'/f'{CORE}.efi',a.headless_log,
                 CORE,BASE,RANGES,FUNCTIONS,a.llvm_library)
    seeds=[int(x,16) for x in re.findall(r'ALLOC_SEED\t([0-9a-f]+)',a.headless_log.read_text())]
    need(seeds==[GET],'unexpected table-backed seed')
    result['table_seeded_entries']=[s-BASE for s in seeds]
    print(json.dumps(result,indent=2))

if __name__=='__main__':main()
