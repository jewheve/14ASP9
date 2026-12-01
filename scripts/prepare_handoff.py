#!/usr/bin/env python3
"""Reproduce known offline inventories from exact FD; no REA installation or device access."""
import argparse, hashlib, json, pathlib, subprocess, sys
import extract_amd_pei as amd

def sha(b):return hashlib.sha256(b).hexdigest()
def run(script,*args,report=None):
    cmd=[sys.executable,str(pathlib.Path(__file__).resolve().parent/script),*map(str,args)]
    if report is None:subprocess.run(cmd,check=True,timeout=900)
    else:
        with report.open('xb') as f:subprocess.run(cmd,stdout=f,check=True,timeout=900)
def main():
    p=argparse.ArgumentParser();p.add_argument('fd',type=pathlib.Path);p.add_argument('output',type=pathlib.Path);p.add_argument('--disassemble',action='store_true');a=p.parse_args();fd=a.fd.resolve();out=a.output.resolve();out.mkdir(exist_ok=False)
    run('inspect.py',fd,out,report=out/'fd-index.json')
    b=(out/'decoded-main.bin').read_bytes();h=sha(b)
    if h!='6f7266ae5c789447fa0b48d1bcaaa8c3e78131abc6483c9e510986b6eee8704a':raise ValueError('wrong stream')
    records=amd.fv(b,4096)
    if len(records)!=503 or sum(len(f['sections']) for f in records)!=1698:raise ValueError('wrong main FV inventory')
    idx=out/'main-independent.json';idx.write_text(json.dumps(dict(input=dict(size=len(b),sha256=h),volumes=[dict(files=records)]),indent=2)+'\n')
    ai=out/'amd-pei-index.json';ac=out/'acpi-index.json';run('extract_amd_pei.py',fd,report=ai);run('acpi_index.py',out/'decoded-main.bin',idx,report=ac)
    run('prepare_inventory.py',fd,idx,ai,ac,out/'inventory','--local-extract','--check-objdump')
    run('hii_inventory.py',out/'decoded-main.bin',idx,report=out/'hii-candidates.json')
    if a.disassemble:run('disassembly_seeds.py',out/'inventory',out/'disassembly-seeds.json','--jobs','4')
    print('Local extraction complete. Do not commit decoded-main.bin or inventory/local-only.')
if __name__=='__main__':main()
