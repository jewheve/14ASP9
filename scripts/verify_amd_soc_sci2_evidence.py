#!/usr/bin/env python3
"""Audit selected SCI2 slices without claiming the containing function is recovered."""
import argparse,hashlib,json,re
from pathlib import Path
from amd_directory_inventory import EXPECTED as FD
from pcd_inventory import amd_stream
from verify_amd_soc_heap_evidence import AMD,extraction
from verify_amd_soc_sci2 import SOC,CORE,BASE,CORE_BASE,FULL_RANGES,RANGES,FUNCTIONS,CORE_RANGES,CORE_FUNCTIONS
from verify_soc_ghidra_audit import audit
from verify_pmf7 import pinned
from verify_spd_cache_read import code_ranges,need

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('inventory','fd','soc_report','soc_extraction','core_report','core_extraction','soc_log','core_log'):
        p.add_argument(name,type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'));a=p.parse_args()
    raw=amd_stream(pinned(a.fd,FD))
    need(hashlib.sha256(raw).hexdigest()==AMD,'wrong AMD stream')
    ex=[extraction(a.inventory,raw,a.soc_report,a.soc_extraction,'soc'),
        extraction(a.inventory,raw,a.core_report,a.core_extraction,'core')]
    path=a.inventory/'local-only/pe'/f'{SOC}.efi'
    soc=audit(path,a.soc_log,SOC,BASE,FULL_RANGES,FUNCTIONS,a.llvm_library)
    core=audit(a.inventory/'local-only/pe'/f'{CORE}.efi',a.core_log,CORE,CORE_BASE,CORE_RANGES,CORE_FUNCTIONS,a.llvm_library)
    need(not re.findall(r'ALLOC_SEED\t([0-9a-f]+)',a.core_log.read_text()),'unexpected Core seed')
    image=pinned(path,SOC);full=code_ranges(path,image,BASE,FULL_RANGES);selected=code_ranges(path,image,BASE,RANGES)
    need(set(selected)<=set(full) and all(selected[x]==full[x] for x in selected),'selected code differs from audited full range')
    print(json.dumps({'rea_version':'7.0.0','amd_stream_sha256':AMD,'rea_extractions':ex,
        'soc_audit':soc,'core_audit':core,'complete_decompilations':soc['complete_decompilations']+core['complete_decompilations'],
        'full_instruction_starts_agree_gnu_llvm_ghidra':len(full)+core['instruction_starts_agree_gnu_llvm_ghidra'],
        'instruction_starts_agree_gnu_llvm_ghidra':len(selected)+core['instruction_starts_agree_gnu_llvm_ghidra'],
        'excluded_soc_starts':len(full)-len(selected),
        'scope':'Static two-PE audit of the containing SCI2 function and selected slices; excluded provider-query middle path and unexecuted epilogue instruction are not recovered.'},indent=2))
if __name__=='__main__':main()
