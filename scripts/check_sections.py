#!/usr/bin/env python3
"""Compare independent top-level section framing to REA inventory; no recursion."""
import hashlib, json, pathlib, struct, sys
b=pathlib.Path(sys.argv[1]).read_bytes()
report=json.loads(pathlib.Path(sys.argv[2]).read_text())
if hashlib.sha256(b).hexdigest()!='6f7266ae5c789447fa0b48d1bcaaa8c3e78131abc6483c9e510986b6eee8704a':
    raise ValueError('unexpected stream')
v=report['volumes'][0]
assert v['offset']==4096 and len(v['files'])==503
files=sections=0
for x in v['files']:
    if not x['sections']:
        assert x['type']==0xf0
        continue
    start=x['offset']; end=start+x['length']
    assert 0<=start<end<=len(b)
    p=start+24
    if b[start+19]&1: p+=8
    items=[]
    while p+4<=end:
        n=int.from_bytes(b[p:p+3],'little'); t=b[p+3]; h=4
        if n==0xffffff:
            if p+8>end: break
            n=struct.unpack_from('<I',b,p+4)[0]; h=8
        if not h<=n<=end-p: break
        items.append((p,n,t))
        p=start+((p+n-start+3)&~3)
    assert items==[(s['offset'],s['length'],s['type']) for s in x['sections']],start
    files+=1;sections+=len(items)
assert (files,sections)==(487,1698)
print(f'PASS files={files} sections={sections}')
