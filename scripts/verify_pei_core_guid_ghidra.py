#!/usr/bin/env python3
"""Reconcile Ghidra's merged tail-call body with explicit original entry ranges."""
import argparse,json,re
from pathlib import Path
from verify_pei_core_guid import CORE,BASE,RANGES,FUNCTIONS,HEAD,SEARCH
from verify_pei_core_relocation import GET
from verify_spd_cache_read import code_ranges,need
from verify_pmf7 import pinned
from verify_apob_memory_map import check_llvm

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory',type=Path);p.add_argument('headless_log',type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'));a=p.parse_args()
    path=a.inventory/'local-only/pe'/f'{CORE}.efi';image=pinned(path,CORE)
    code=code_ranges(path,image,BASE,RANGES);check_llvm(code,image,a.llvm_library,BASE)
    log=a.headless_log.read_text()
    need(re.findall(r'ALLOC_SEED\t([0-9a-f]+)',log)==[f'{GET:x}'],'unexpected seed')
    need(re.search(r'APOB_AUDIT\t09b05216\tmissing\t-',log),'unexpected separate search discovery')
    found={}
    for m in re.finditer(r'APOB_AUDIT\t([0-9a-f]+)\t(\w+)\t([0-9a-f,]+)(?:\s|$)',log):
        entry=int(m[1],16)-BASE
        starts=[int(x,16) for x in m[3].split(',')]
        need(m[2]=='decompiled' and entry not in found and len(starts)==len(set(starts)),'bad audit row')
        found[entry]=set(starts)
    need(set(found)==set(FUNCTIONS)-{SEARCH-BASE},'missing or extra decompilation')
    rows=[];seen=set()
    for entry,starts in found.items():
        low=SEARCH-BASE if entry==HEAD-BASE else entry
        expected={pc for pc in code if BASE+low<=pc<BASE+FUNCTIONS[entry]}
        need(starts==expected and not seen&starts,'boundary mismatch')
        seen.update(starts);rows.append({'entry':entry,'instruction_starts':len(starts),'decompiled':True})
    need(seen==set(code),'incomplete Ghidra union')
    print(json.dumps({'image_sha256':CORE,'ghidra_version':'12.2','complete_decompilations':len(rows),'instruction_starts_agree_gnu_llvm_ghidra':len(seen),'functions':rows,'merged_tail_entry':SEARCH-BASE,'merged_into_entry':HEAD-BASE,'table_seeded_entries':[GET-BASE],'scope':'Exact instruction-start union; Ghidra merges search tail entry into head wrapper; no independent decompilation claim for search.'},indent=2))
if __name__=='__main__':main()
