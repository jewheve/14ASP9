#!/usr/bin/env python3
"""Inventory checksum-valid DSDT/SSDT candidates; no AML evaluation or namespace inference."""
import hashlib,json,pathlib,re,sys
b=pathlib.Path(sys.argv[1]).read_bytes()
if hashlib.sha256(b).hexdigest()!='6f7266ae5c789447fa0b48d1bcaaa8c3e78131abc6483c9e510986b6eee8704a': raise ValueError('unexpected decoded-main stream')
files=json.loads(pathlib.Path(sys.argv[2]).read_text())['volumes'][0]['files']
keys=(b'FANS',b'FA1S',b'FA2S',b'_FST',b'_FIF',b'_FPS',b'_FSL',b'_TMP',b'_CRT',b'APMF',b'APTS',b'ECFanRPM')
out=[]
for m in re.finditer(rb'DSDT|SSDT',b):
    p=m.start();n=int.from_bytes(b[p+4:p+8],'little')
    if not 36<=n<=min(len(b)-p,1024*1024):continue
    d=b[p:p+n]
    if sum(d)%256:continue
    f=next((x for x in files if x['offset']<=p and p+n<=x['offset']+x['length']),None)
    s=next((x for x in f['sections'] if x['offset']<=p and p+n<=x['offset']+x['length']),None) if f else None
    out.append(dict(signature=m[0].decode(),offset=p,length=n,sha256=hashlib.sha256(d).hexdigest(),oem_id=d[10:16].decode('ascii','replace').rstrip('\0 '),oem_table_id=d[16:24].decode('ascii','replace').rstrip('\0 '),ffs_guid=f['guid'] if f else None,section_offset=s['offset'] if s else None,section_type=s['type'] if s else None,raw_names={k.decode():[x.start() for x in re.finditer(re.escape(k),d)] for k in keys if k in d}))
print(json.dumps(out,indent=2))
