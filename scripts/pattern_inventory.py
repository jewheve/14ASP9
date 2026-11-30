#!/usr/bin/env python3
"""Byte-pattern evidence only, not semantic or physical flash classification."""
import hashlib, itertools, json, pathlib, re, sys

def sha(b): return hashlib.sha256(b).hexdigest()
def main():
    b=pathlib.Path(sys.argv[1]).read_bytes()
    if sha(b)!='5fc3f0eab82755b04b6cf98398281c72f21c7af83a5430666e925e3201a88dff': raise ValueError('wrong FD')
    unknown=[(22692,20480880),(32441200,32453488),(32895856,33059696),(35550064,35609728)]
    runs=[]
    for a,z in unknown:
        for m in re.finditer(rb'\x00{4096,}|\xff{4096,}',b[a:z]):
            runs.append([a+m.start(),a+m.end(),m[0][0]])
    # Independent run-boundary algorithm, without regular expressions.
    other=[]
    for a,z in unknown:
        p=a
        for v,g in itertools.groupby(b[a:z]):
            n=sum(1 for _ in g)
            if v in (0,255) and n>=4096: other.append([p,p+n,v])
            p+=n
        if p!=z: raise ValueError('bad traversal')
    if runs!=other: raise ValueError('run disagreement')
    # Extend a repeated-block anchor in both directions; compare entire span.
    a=0x334b20;delta=0x54c000;l=r=a
    while l and b[l-1]==b[l+delta-1]: l-=1
    while r+delta<len(b) and b[r]==b[r+delta]: r+=1
    if b[l:r]!=b[l+delta:r+delta] or r>l+delta: raise ValueError('bad repeat')
    print(json.dumps(dict(coordinate='FD file offsets; half-open',min_run=4096,runs=runs,counts={str(v):sum(z-a for a,z,x in runs if x==v) for v in (0,255)},duplicate=dict(first=[l,r],second=[l+delta,r+delta],length=r-l,sha256=sha(b[l:r])),note='Uniform runs and duplicate bytes do not establish padding, erase state, or recovery role. Duplicate overlaps uniform runs; never add both as coverage.'),indent=2))
if __name__=='__main__': main()
