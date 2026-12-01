#!/usr/bin/env python3
"""Identify structurally framed HII forms packages, without evaluating or altering settings."""
import collections, hashlib, json, pathlib, re, sys

def scan(b,base=0):
    for m in re.finditer(rb'\x02\x0e[\x80-\xff]',b):
        p=m.start()-3
        if p<0:continue
        n=int.from_bytes(b[p:p+3],'little');z=p+n
        if not 27<=n<=min(2*1024*1024,len(b)-p):continue
        q=p+4;stack=[];ops=collections.Counter();forms=0
        while q+2<=z:
            op,fl=b[q:q+2];l=fl&127
            if not (2<=l<=z-q and 1<=op<=0x64):break
            if op==0xe:
                if l<23 or not fl&128:break
                forms+=1
            if op==0x29:
                if l!=2 or fl&128 or not stack:break
                stack.pop()
            elif fl&128:stack.append(op)
            ops[op]+=1;q+=l
        if q==z and not stack and forms:
            yield dict(offset=base+p,length=n,sha256=hashlib.sha256(b[p:z]).hexdigest(),opcodes=sum(ops.values()),form_sets=forms,forms=ops[1],one_of=ops[5],checkbox=ops[6],numeric=ops[7],varstore=ops[0x24],varstore_efi=ops[0x26],opcode_counts={hex(k):v for k,v in sorted(ops.items())})

def main():
    b=pathlib.Path(sys.argv[1]).read_bytes();j=json.loads(pathlib.Path(sys.argv[2]).read_text())
    if hashlib.sha256(b).hexdigest()!='6f7266ae5c789447fa0b48d1bcaaa8c3e78131abc6483c9e510986b6eee8704a':raise ValueError('unexpected stream')
    full=list(scan(b));per=[]
    for v in j['volumes']:
        for f in v['files']:
            for s in f['sections']:
                p=s['offset'];z=p+s['length']
                for rec in scan(b[p:z],p):per.append(dict(**rec,ffs_guid=f['guid'],ffs_offset=f['offset'],section_type=s['type'],section_offset=p))
    if [(x['offset'],x['length'],x['sha256']) for x in full]!=[(x['offset'],x['length'],x['sha256']) for x in per]:raise ValueError('containment mismatch')
    print(json.dumps(dict(stream='decoded-main',candidates=per,summary={k:sum(r[k] for r in per) for k in ('opcodes','form_sets','forms','one_of','checkbox','numeric','varstore','varstore_efi')},note='Structural candidates only; requires string-package linkage, question semantics, dynamic registration and consumer tracing. No values or settings modified.'),indent=2))
if __name__=='__main__':main()
