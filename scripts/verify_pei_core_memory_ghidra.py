#!/usr/bin/env python3
"""Compare the four selected memory-service function bodies against Ghidra."""
import argparse
import json
from pathlib import Path
from verify_soc_ghidra_audit import audit
from verify_pei_core_memory import CORE, BASE, RANGES, FUNCTIONS

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory',type=Path)
    p.add_argument('headless_log',type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'))
    a=p.parse_args()
    print(json.dumps(audit(a.inventory/'local-only/pe'/f'{CORE}.efi',a.headless_log,
                           CORE,BASE,RANGES,FUNCTIONS,a.llvm_library),indent=2))

if __name__=='__main__':main()
