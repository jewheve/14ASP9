#!/usr/bin/env python3
"""Check the transient Ghidra slice audit without retaining vendor pseudocode."""
import argparse
import json
from pathlib import Path
import re
from verify_pei_core_phit import BASE, CORE, RANGES
from verify_spd_cache_read import code_ranges, need
from verify_pmf7 import pinned
from verify_apob_memory_map import check_llvm

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory',type=Path)
    p.add_argument('log',type=Path)
    a=p.parse_args()
    path=a.inventory/'local-only/pe'/f'{CORE}.efi'
    image=pinned(path,CORE)
    code=code_ranges(path,image,BASE,RANGES)
    check_llvm(code,image,Path('/lib/x86_64-linux-gnu/libLLVM-19.so'),BASE)
    rows=re.findall(r'PHIT_AUDIT\t([0-9a-f]+)\t(true|false)\t([0-9a-f,]+)',a.log.read_text())
    need(len(rows)==1,'missing or duplicate Ghidra slice audit')
    entry,done,starts=rows[0]
    addresses=[int(s,16) for s in starts.split(',')]
    need(done=='true' and int(entry,16)==0x09b0167e and len(addresses)==len(set(addresses)) and set(addresses)==set(code),'Ghidra slice mismatch')
    print(json.dumps({'image_sha256':CORE,'ghidra_version':'12.2','containing_function_entry':int(entry,16)-BASE,
                      'containing_function_decompiled':True,'slice_instruction_boundaries_agree':len(code),
                      'scope':'Selected cold-entry slice only, not semantic proof of entire containing function.'},indent=2))

if __name__=='__main__':main()
