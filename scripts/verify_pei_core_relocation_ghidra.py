#!/usr/bin/env python3
"""Reconcile the full function and selected PHIT slice boundaries."""
import argparse
import json
from pathlib import Path
import re
from verify_soc_ghidra_audit import audit
from verify_pei_core_relocation import (CORE, BASE, FUNCTION_RANGES, FUNCTIONS,
                                        GET, UPDATE_RANGE)
from verify_pmf7 import pinned
from verify_spd_cache_read import code_ranges, need
from verify_apob_memory_map import check_llvm


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory',type=Path)
    p.add_argument('headless_log',type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'))
    a=p.parse_args()
    path=a.inventory/'local-only/pe'/f'{CORE}.efi'
    result=audit(path,a.headless_log,CORE,BASE,FUNCTION_RANGES,FUNCTIONS,a.llvm_library)
    log=a.headless_log.read_text()
    seeds=[int(s,16) for s in re.findall(r'RELOC_SEED\t([0-9a-f]+)',log)]
    need(seeds==[GET],'unexpected evidence-backed function seed')
    rows=re.findall(r'RELOC_SLICE\t([0-9a-f]+)\t(true|false)\t([0-9a-f,]+)',log)
    need(len(rows)==1,'missing or duplicate slice')
    entry,status,starts=rows[0]
    starts=[int(i,16) for i in starts.split(',')]
    raw=pinned(path,CORE)
    code=code_ranges(path,raw,BASE,(UPDATE_RANGE,))
    check_llvm(code,raw,a.llvm_library,BASE)
    need(status=='true' and int(entry,16)==0x09b0167e and
         len(starts)==len(set(starts)) and set(starts)==set(code),'PHIT slice mismatch')
    result['table_seeded_entry']=GET-BASE
    result['containing_function_entry']=int(entry,16)-BASE
    result['containing_function_decompiled']=True
    result['slice_instruction_starts_agree']=len(code)
    result['total_selected_instruction_starts_agree']=len(code)+result['instruction_starts_agree_gnu_llvm_ghidra']
    result['scope']='Complete selected function boundaries and PHIT slice, not semantic proof of entire containing function.'
    print(json.dumps(result,indent=2))

if __name__=='__main__':main()
