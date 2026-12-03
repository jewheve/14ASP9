#!/usr/bin/env python3
"""Independent core service extraction and native full-function audit."""
import argparse,hashlib,json,re
from pathlib import Path
from amd_directory_inventory import EXPECTED as FD
from pcd_inventory import amd_stream
from verify_amd_soc_heap_evidence import AMD,extraction
from verify_pei_core_ppi import CORE,BASE,RANGES,LEAF,END
from verify_pmf7 import pinned
from verify_soc_ghidra_audit import audit
from verify_spd_cache_read import need

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('inventory','fd','rea_report','rea_extraction','headless_log'):
        p.add_argument(n,type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'));a=p.parse_args()
    raw=amd_stream(pinned(a.fd,FD));need(hashlib.sha256(raw).hexdigest()==AMD,'unexpected AMD stream')
    ex=extraction(a.inventory,raw,a.rea_report,a.rea_extraction,'core')
    core=audit(a.inventory/'local-only/pe'/f'{CORE}.efi',a.headless_log,CORE,BASE,RANGES,
        {LEAF-BASE:END-BASE},a.llvm_library)
    seed=re.findall(r'PPI_SEED\t([0-9a-f]+)',a.headless_log.read_text())
    need(seed in ([],[f'{LEAF:x}']),'unexpected service seed')
    print(json.dumps({'rea_version':'7.0.0','amd_stream_sha256':AMD,'rea_extractions':[ex],
        'core_audit':core,'table_seeded_entries':[int(x,16)-BASE for x in seed],
        'complete_decompilations':core['complete_decompilations'],
        'instruction_starts_agree_gnu_llvm_ghidra':core['instruction_starts_agree_gnu_llvm_ghidra'],
        'scope':'Fresh independent original core FFS extraction and Ghidra full-function boundary audit; CCX consumer audit recorded separately in Stage 53.'},indent=2))
if __name__=='__main__':main()
