#!/usr/bin/env python3
"""Check both pinned REA extractions and independent native instruction audits."""
import argparse
import hashlib
import json
from pathlib import Path
import re

from amd_directory_inventory import EXPECTED as FD
from pcd_inventory import amd_stream
from verify_amd_soc_heap import (SOC, CORE, BASE, CORE_BASE, RANGES, FUNCTIONS,
                                 CORE_RANGES, CORE_FUNCTIONS, GET)
from verify_pmf7 import pinned
from verify_soc_ghidra_audit import audit
from verify_spd_cache_read import need

AMD = '24ad83fe94b86283b917349434117a39951413c7952398fad7666116cdc4d302'
SELECTIONS = {
    'soc': (SOC, 855016, 43186, 'eaf18db2-fbfd-4e50-8e77-aac8191628b5',
            '6f7405da9d990feaeaf4c35009ee3f3caee97ce3e6fc560e027c1ba35b396d05',
            855136, 43008, 5),
    'core': (CORE, 4584, 23098, '52c05b14-0b98-496c-bc3b-04b50211d680',
             '394e98ec34d3cca75fa3ab1fbbc986abfce16c28ad2f30da35f3d049e230b416',
             4640, 23008, 4),
}

def extraction(inventory, raw, report, root, name):
    digest,offset,length,guid,ffs_sha,pe_off,pe_len,count = SELECTIONS[name]
    need(hashlib.sha256(raw[offset:offset+length]).hexdigest()==ffs_sha,'wrong pinned FFS')
    evidence=json.loads(report.read_text())
    if 'data' in evidence:
        need(evidence['ok'] is True,'REA output unsuccessful')
        evidence=evidence['data']
    result=evidence['normalized_result']
    need(evidence['operation']=='extract_uefi_firmware' and
         evidence['subject']['identity']['sha256']==AMD,'wrong REA input')
    need(result['parser']=={'name':'rea-uefi','version':'1.0.0'} and
         result['selection']=={'offset':offset,'length':length,'source_stream':None,'target_kind':'ffs-file'} and
         result['coverage']=='complete' and not result['extraction_gaps'],'wrong REA selection')
    root=root.resolve();rows=[];seen=set()
    for row in result['files']:
        path=(root/row['relative_path']).resolve()
        need(path.is_relative_to(root) and path not in seen and row['ffs_file']['guid']==guid,'wrong FFS path')
        seen.add(path);data=pinned(path,row['sha256'])
        start,n=(row['original_file_range'][x] for x in ('offset','length'))
        need(offset<=start<start+n<=offset+length and n==len(data)==row['size'] and
             data==raw[start:start+n],'wrong extracted section bytes')
        rows.append({'offset':start,'length':n,'sha256':row['sha256']})
    need(len(rows)==count and sum(x['length'] for x in rows)==result['published_bytes'] and
         len({x['offset'] for x in rows})==count,'wrong section count')
    need({'offset':pe_off,'length':pe_len,'sha256':digest} in rows and
         pinned(inventory/'local-only/pe'/f'{digest}.efi',digest)==raw[pe_off:pe_off+pe_len],
         'PE does not agree with independent inventory')
    return {'image_sha256':digest,'ffs_offset':offset,'ffs_length':length,'ffs_sha256':ffs_sha,
            'ffs_guid':guid,'files':sorted(rows,key=lambda x:x['offset'])}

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
         'scope':'Static pinned two-PE extraction and decompilation/boundary evidence, not hardware verification.'},indent=2))
if __name__=='__main__':main()
