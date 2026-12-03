#!/usr/bin/env python3
"""Reconcile the complete SCI2 caller and both pinned dependency images."""
import argparse,json,re
from pathlib import Path
from amd_directory_inventory import EXPECTED as FD
from pcd_inventory import amd_stream
from verify_amd_soc_heap_evidence import AMD,extraction
from verify_amd_soc_sci2_full import SOC,CORE,BASE,CORE_BASE,RANGES,FUNCTIONS,CORE_RANGES,CORE_FUNCTIONS,GET
from verify_pmf7 import pinned
from verify_soc_ghidra_audit import audit
from verify_spd_cache_read import need
import hashlib

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('inventory','fd','soc_report','soc_extraction','core_report','core_extraction','soc_log','core_log'):
        p.add_argument(name,type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'));a=p.parse_args()
    raw=amd_stream(pinned(a.fd,FD))
    need(hashlib.sha256(raw).hexdigest()==AMD,'wrong AMD image')
    ex=[extraction(a.inventory,raw,a.soc_report,a.soc_extraction,'soc'),
        extraction(a.inventory,raw,a.core_report,a.core_extraction,'core')]
    soc=audit(a.inventory/'local-only/pe'/f'{SOC}.efi',a.soc_log,SOC,BASE,RANGES,FUNCTIONS,a.llvm_library)
    core=audit(a.inventory/'local-only/pe'/f'{CORE}.efi',a.core_log,CORE,CORE_BASE,CORE_RANGES,CORE_FUNCTIONS,a.llvm_library)
    need(re.findall(r'ALLOC_SEED\t([0-9a-f]+)',a.core_log.read_text())==[f'{GET:x}'],'unexpected table seed')
    print(json.dumps({'rea_version':'7.0.0','amd_stream_sha256':AMD,'rea_extractions':ex,
        'soc_audit':soc,'core_audit':core,'table_seeded_core_entries':[GET-CORE_BASE],
        'complete_decompilations':soc['complete_decompilations']+core['complete_decompilations'],
        'instruction_starts_agree_gnu_llvm_ghidra':soc['instruction_starts_agree_gnu_llvm_ghidra']+core['instruction_starts_agree_gnu_llvm_ghidra'],
        'scope':'Static two-PE audit of the complete SCI2 caller and dependencies; diagnostic and external provider bodies excluded.'},indent=2))
if __name__=='__main__':main()
