#!/usr/bin/env python3
"""Inventory the known EFI update wrapper without executing it or exporting certificate data."""
import hashlib, json, pathlib, struct, sys
EXPECTED='5fc3f0eab82755b04b6cf98398281c72f21c7af83a5430666e925e3201a88dff'
def sha(b): return hashlib.sha256(b).hexdigest()
def require(x):
    if not x: raise ValueError('unexpected PE wrapper')
def main():
    b=pathlib.Path(sys.argv[1]).read_bytes();require(sha(b)==EXPECTED and b[:2]==b'MZ')
    p=struct.unpack_from('<I',b,60)[0];require(b[p:p+4]==b'PE\0\0')
    machine,count,_,_,_,opt_size,_=struct.unpack_from('<HHIIIHH',b,p+4);o=p+24
    require(machine==0x8664 and count==4 and opt_size==240 and struct.unpack_from('<H',b,o)[0]==0x20b)
    headers=struct.unpack_from('<I',b,o+60)[0];entry=struct.unpack_from('<I',b,o+16)[0]
    require(p+24+opt_size+40*count<=headers<=len(b))
    require(struct.unpack_from('<I',b,o+108)[0]>=6)
    cert,cert_size=struct.unpack_from('<II',b,o+112+4*8)
    reloc_rva,reloc_size=struct.unpack_from('<II',b,o+112+5*8)
    sections=[];prev=headers
    for i in range(count):
        s=o+opt_size+40*i;name=b[s:s+8].rstrip(b'\0').decode('ascii');v,va,raw,rp=struct.unpack_from('<IIII',b,s+8)
        require(prev==rp and rp+raw<=len(b) and v<=raw)
        sections.append(dict(name=name,virtual_size=v,rva=va,raw_size=raw,raw_offset=rp,sha256=sha(b[rp:rp+raw])));prev=rp+raw
    require(prev==cert and cert+cert_size==len(b) and cert%8==0)
    csz,rev,typ=struct.unpack_from('<IHH',b,cert);require(csz==cert_size and rev==0x200 and typ==2)
    s=sections[-1];require(s['name']=='.reloc' and s['rva']<=reloc_rva<s['rva']+s['raw_size'])
    start=s['raw_offset']+reloc_rva-s['rva'];end=start+reloc_size;require(end<=cert)
    q=start;blocks=[]
    while q<end:
        require(q+8<=end);r,n=struct.unpack_from('<II',b,q);require(8<=n<=end-q and n%2==0)
        entries=struct.unpack_from('<'+'H'*((n-8)//2),b,q+8)
        require(all(e>>12 in (0,10) for e in entries))
        blocks.append(dict(file_offset=q,page_rva=r,length=n,entries=len(entries),types=sorted(set(e>>12 for e in entries))))
        q+=n
    require(q==end)
    ranges=[(0,headers,'PE_HEADERS')]+[(s['raw_offset'],s['raw_offset']+s['raw_size'],'PE_SECTION_'+(s['name'] or 'UNNAMED')) for s in sections[:-1]]+[(start,end,'PE_BASE_RELOCATION_DIRECTORY'),(cert,cert+cert_size,'PE_CERTIFICATE_CONTAINER')]
    out=dict(source_sha256=EXPECTED,bytes=len(b),entry_rva=entry,sections=sections,relocation_blocks=blocks,certificate={'offset':cert,'length':csz,'revision':rev,'type':typ,'trust_verified':False},classified_ranges=[dict(start=a,end=z,kind=k,sha256=sha(b[a:z])) for a,z,k in ranges],note='Entire .reloc section is not relocation data; payload beyond relocation directory is separately analyzed.')
    print(json.dumps(out,indent=2))
if __name__=='__main__':main()
