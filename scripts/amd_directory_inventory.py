#!/usr/bin/env python3
"""Read-only, hash-pinned AMD directory framing and APCB candidate inventory.
No payload export, address resolution, authentication, or configuration edits.
"""
import collections, hashlib, json, pathlib, re, struct, sys

EXPECTED = '5fc3f0eab82755b04b6cf98398281c72f21c7af83a5430666e925e3201a88dff'
STRIDES = {b'$PSP':16,b'$PL2':16,b'$BHD':24,b'$BL2':24}
def sha(b): return hashlib.sha256(b).hexdigest()
def fletcher_fold(data):
    a=b=65535
    for (v,) in struct.iter_unpack('<H',data):
        a+=v; a=(a&65535)+(a>>16)
        b+=a; b=(b&65535)+(b>>16)
    return (b<<16)|a

def fletcher_sum(data):
    # Equivalent weighted-sum formulation, using one's-complement residues.
    words=[v for (v,) in struct.iter_unpack('<H',data)]
    a=sum(words)%65535 or 65535
    b=sum((len(words)-i)*v for i,v in enumerate(words))%65535 or 65535
    return (b<<16)|a

def directory(data,p):
    if p<0 or p+16>len(data): raise ValueError('header bounds')
    magic,checksum,count,_=struct.unpack_from('<4sIII',data,p)
    if magic not in STRIDES or not 1<=count<=255: raise ValueError('signature or count')
    n=16+count*STRIDES[magic]
    if p+n>len(data): raise ValueError('entry bounds')
    body=data[p+8:p+n]
    if checksum!=fletcher_fold(body) or checksum!=fletcher_sum(body): raise ValueError('checksum')
    return dict(offset=p,length=n,magic=magic.decode(),entries=count,entry_stride=STRIDES[magic],sha256=sha(data[p:p+n]))

def apcb_candidate(data,p):
    if p<0 or p+32>len(data) or data[p:p+4]!=b'APCB': raise ValueError('header bounds or signature')
    n=struct.unpack_from('<I',data,p+8)[0]
    if not 32<=n<=min(4*1024*1024,len(data)-p): raise ValueError('candidate length')
    if sum(data[p:p+n])%256: raise ValueError('additive checksum')
    return dict(offset=p,length=n,magic='APCB',sha256=sha(data[p:p+n]))

def scan(data):
    accepted=[];rejected=collections.Counter()
    for m in re.finditer(rb'\$(?:PSP|PL2|BHD|BL2)|APCB',data):
        p=m.start();magic=m[0]
        try: rec=apcb_candidate(data,p) if magic==b'APCB' else directory(data,p)
        except ValueError as e: rejected[(magic.decode(),str(e))]+=1;continue
        accepted.append(rec)
    return accepted,[dict(magic=k[0],reason=k[1],count=v) for k,v in sorted(rejected.items())]

def check_mutations(data,records):
    count=0
    for r in records:
        p,n=r['offset'],r['length'];blob=data[p:p+n];parser=apcb_candidate if r['magic']=='APCB' else directory
        for test in (blob[:-1],blob[:8]+b'\xff'*4+blob[12:],blob[:-1]+bytes([blob[-1]^1])):
            try: parser(test,0)
            except ValueError: count+=1
            else: raise ValueError('mutation unexpectedly accepted')
    return count

def main():
    b=pathlib.Path(sys.argv[1]).read_bytes()
    if sha(b)!=EXPECTED:raise ValueError('unexpected FD')
    accepted,rejected=scan(b);dirs=[r for r in accepted if r['magic']!='APCB'];apcb=[r for r in accepted if r['magic']=='APCB']
    # Coverage of recognized directory containers only; APCB header format is provisional.
    prior=[(0,22692),(20480880,32441200),(32453488,32895856),(33059696,35550064),(35609728,35611176)]
    added=0
    for r in dirs:
        p,n=r['offset'],r['length']
        if any(p<z and a<p+n for a,z in prior):raise ValueError('coverage overlap')
        prior.append((p,p+n));added+=n
    print(json.dumps(dict(source_sha256=EXPECTED,directories=dirs,apcb_candidates=apcb,rejected_signature_counts=rejected,summary=dict(directory_count=len(dirs),directory_unique_hashes=len({r['sha256'] for r in dirs}),directory_entries=sum(r['entries'] for r in dirs),directory_bytes=added,apcb_candidate_count=len(apcb),apcb_unique_hashes=len({r['sha256'] for r in apcb}),apcb_candidate_bytes=sum(r['length'] for r in apcb),negative_tests_rejected=check_mutations(b,accepted)),scope='directory framing checks only; APCB length at +8 provisional; no authentication, payload interpretation, flash mapping or runtime proof'),indent=2))
if __name__=='__main__':main()
