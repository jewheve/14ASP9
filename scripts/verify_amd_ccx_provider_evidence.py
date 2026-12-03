#!/usr/bin/env python3
"""Recheck pinned CCX dependency, REA extraction and three decoder ranges."""
import argparse,hashlib,json,re,uuid
from pathlib import Path
from amd_directory_inventory import EXPECTED as FD
from pcd_inventory import amd_stream
from prepare_inventory import depex
from verify_amd_soc_heap_evidence import AMD,SELECTIONS,extraction
from verify_amd_ccx_provider import CCX,BASE,RANGES,GUID
from verify_apob_memory_map import check_llvm
from verify_pmf7 import pinned
from verify_spd_cache_read import code_ranges,need

DEPS='0c5cd946e22d0496bd1d79eb6e4921bf59ea684468adcf93bbafe651a94e1cee'
DEPEX='6753e5387561ecb1683a9faf11c1dbeca509c4010fe4dcda9050222b29fe3450'
MAIN='6f7266ae5c789447fa0b48d1bcaaa8c3e78131abc6483c9e510986b6eee8704a'
CCX_FFS='a2aa0a8f-43d5-4b21-a26b-5d02476ad457'
KEY=uuid.UUID('6ecf3bff-9436-49e3-b333-74dfcac7b904')
EXTRA=(0x09c0717b-BASE,0x09c0719d-BASE)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('inventory','fd','decoded_main','rea_report','rea_extraction','headless_log'):
        p.add_argument(n,type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'));a=p.parse_args()
    raw=pinned(a.fd,FD);amd=amd_stream(raw);main=pinned(a.decoded_main,MAIN)
    need(hashlib.sha256(amd).hexdigest()==AMD,'wrong AMD stream')
    scans={}
    for name,data in (('FD',raw),('decoded-main',main),('amd-pei',amd)):
        hits=[];pos=0
        while (off:=data.find(KEY.bytes_le,pos))>=0:
            hits.append(off);pos=off+1
        scans[name]=hits
    need(scans=={'FD':[],'decoded-main':[],'amd-pei':[0xd9880,0x104f5a,0x10c630]},'wrong stream references')
    SELECTIONS['ccx']=(CCX,1068776,38310,CCX_FFS,
        '14c9512cb00801c7a735ce2dfd59d87d6af7cca41349cd4cc21694a727394681',1069024,38016,4)
    ex=extraction(a.inventory,amd,a.rea_report,a.rea_extraction,'ccx')
    rows=json.loads(pinned(a.inventory/'depex.json',DEPS))
    row=[r for r in rows if r['stream']=='amd-pei' and r['ffs_guid']==CCX_FFS and r['offset']==1068804]
    need(len(row)==1,'missing dependency row');row=row[0]
    body=amd[1068804:1069020]
    need(row['length']==len(body)==216 and row['sha256']==hashlib.sha256(body).hexdigest()==DEPEX and
         row['section_type']==27 and row['postfix']==depex(body,27)['postfix'] and
         row['postfix'].count(str(KEY))==1 and len(row['postfix'])==23 and row['postfix'][12:]==['AND']*11,
         'unexpected CCX dependency expression')
    path=a.inventory/'local-only/pe'/f'{CCX}.efi';image=pinned(path,CCX);ranges=(*RANGES,EXTRA)
    code=code_ranges(path,image,BASE,ranges);check_llvm(code,image,a.llvm_library,BASE)
    starts={}
    for m in re.finditer(r'PPI_AUDIT\t([0-9a-f]+):([0-9a-f]+)\t([0-9a-f]+)\t(decompiled|unavailable)\t([0-9a-f,]+)',a.headless_log.read_text()):
        lo,hi,entry=(int(m[i],16) for i in (1,2,3))
        need((lo-BASE,hi-BASE) in ranges and (lo,hi) not in starts and m[4]=='decompiled','bad Ghidra audit')
        actual=[int(x,16) for x in m[5].split(',')]
        need(actual==sorted(pc for pc in code if lo<=pc<hi),'Ghidra instruction boundary mismatch')
        starts[lo,hi]={'range':[lo-BASE,hi-BASE],'containing_entry':entry-BASE,'starts':len(actual)}
    need(len(starts)==len(ranges),'incomplete Ghidra audit')
    # Static method-slot observation only; no method execution.
    need(code[0x09c07194][1:]==('mov',('eax','dword ptr [esp+0x6c]')) and
         code[0x09c0719a][1:]==('call',('dword ptr [eax+0x4]',)),'wrong later indirect call')
    print(json.dumps({'rea_version':'7.0.0','rea_extractions':[ex],'amd_stream_sha256':AMD,
        'literal_guid_offsets':scans,'depex':{'offset':1068804,'length':216,'sha256':DEPEX,'required_guid':str(KEY),'guid_count':12,'operator':'AND'},
        'complete_decompilations':len({x['containing_entry'] for x in starts.values()}),
        'instruction_starts_agree_gnu_llvm_ghidra':len(code),'slices':[starts[k] for k in sorted(starts)],
        'scope':'Bounded literal search and dependency evidence, verified static consumer slices; no installed provider or method implementation established.'},indent=2))
if __name__=='__main__':main()
