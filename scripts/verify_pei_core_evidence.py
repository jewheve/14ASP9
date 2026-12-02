#!/usr/bin/env python3
"""Verify a local REA extraction and table-backed Ghidra audit, without exporting bytes."""
import argparse
import hashlib
import json
from pathlib import Path
import re
from pcd_inventory import amd_stream
from amd_directory_inventory import EXPECTED as FD
from verify_pmf7 import pinned
from verify_spd_cache_read import need
from verify_soc_ghidra_audit import audit
from verify_pei_core_hob import CORE, BASE, RANGES, FUNCTIONS, GET, CREATE

AMD = '24ad83fe94b86283b917349434117a39951413c7952398fad7666116cdc4d302'
FFS_GUID = '52c05b14-0b98-496c-bc3b-04b50211d680'


def compare(inventory, fd, report, extraction, initial_log, seeded_log, llvm):
    raw = amd_stream(pinned(fd, FD))
    need(hashlib.sha256(raw).hexdigest() == AMD, 'wrong AMD stream')
    evidence = json.loads(report.read_text()); result = evidence['normalized_result']
    need(evidence['operation'] == 'extract_uefi_firmware' and evidence['subject']['identity']['sha256'] == AMD,
         'wrong REA input or operation')
    need(result['parser'] == {'name': 'rea-uefi', 'version': '1.0.0'}, 'wrong REA parser')
    need(result['selection'] == {'offset': 4584, 'length': 23098, 'source_stream': None, 'target_kind': 'ffs-file'}, 'wrong FFS selection')
    rows = []
    root = extraction.resolve()
    for row in result['files']:
        path = (root / row['relative_path']).resolve()
        need(path.is_relative_to(root) and row['ffs_file']['guid'] == FFS_GUID, 'wrong extraction path or FFS')
        data = pinned(path, row['sha256']); offset = row['original_file_range']['offset']; length = row['original_file_range']['length']
        need(4584 <= offset < offset+length <= 4584+23098 and len(data) == row['size'] == length and data == raw[offset:offset+length], 'inconsistent original stream bytes')
        rows.append({'offset': offset, 'length': length, 'sha256': row['sha256']})
    need(len(rows) == 4 and len({r['offset'] for r in rows}) == 4 and sum(r['length'] for r in rows) == result['published_bytes'], 'wrong extraction section count or total size')
    pe = inventory / 'local-only/pe' / f'{CORE}.efi'
    image = pinned(pe, CORE)
    need(any(r == {'offset': 4640, 'length': len(image), 'sha256': CORE} for r in rows), 'missing PeiCore extraction')
    need(image == raw[4640:4640+len(image)], 'inventory/REA/stream mismatch')
    before = initial_log.read_text(); after = seeded_log.read_text()
    need(re.search(r'APOB_AUDIT\t0?9b04317\tmissing\t-', before) is not None and re.search(r'APOB_AUDIT\t0?9b04327\tdecompiled\t', before) is not None,'unexpected initial Ghidra discovery')
    seeds = [int(s, 16) for s in re.findall(r'APOB_SEED\t([0-9a-f]+)', after)]
    need(seeds == [GET], 'unexpected table-backed manual discovery')
    ghidra = audit(pe, seeded_log, CORE, BASE, RANGES, FUNCTIONS, llvm)
    return {'rea_version':'7.0.0','amd_stream_sha256':AMD,'ffs_guid':FFS_GUID,'ffs_offset':4584,
            'rea_verified_files': sorted(rows,key=lambda r:r['offset']), 'pei_core_bytes_equal_inventory':True,
            'ghidra_auto_discovered_functions':1,'ghidra_seeded_service_entry':GET-BASE,'ghidra_audit':ghidra,
            'scope':'Static byte provenance and table-backed function analysis; not runtime dispatch or bootability.'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('inventory','fd','rea_report','extraction','initial_log','seeded_log'): p.add_argument(arg,type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so')); a=p.parse_args()
    print(json.dumps(compare(a.inventory,a.fd,a.rea_report,a.extraction,a.initial_log,a.seeded_log,a.llvm_library),indent=2))

if __name__=='__main__': main()
