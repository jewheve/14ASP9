#!/usr/bin/env python3
"""Read-only bounded inventory of FD and decoded main stream; no executable input is run."""
import hashlib, json, lzma, pathlib, struct, sys, uuid
sha=lambda b:hashlib.sha256(b).hexdigest()
def scan(b):
    hits=[]; pos=0
    while (p:=b.find(b'_FVH',pos))>=0:
        pos=p+1; o=p-40
        if o<0 or o+64>len(b):continue
        n,h=struct.unpack_from('<Q8xH',b,o+32)
        if not (64<=h<=n<=len(b)-o and h%2==0 and sum(struct.unpack_from('<'+'H'*(h//2),b,o))%65536==0):continue
        maps=[]; q=o+56
        while q+8<=o+h:
            count,block=struct.unpack_from('<II',b,q); q+=8
            if not count and not block:break
            if not count or not block:break
            maps.append(count*block)
        else:continue
        if count or block or sum(maps)!=n:continue
        hits.append({'offset':o,'length':n,'guid':str(uuid.UUID(bytes_le=b[o+16:o+32])),'sha256':sha(b[o:o+n])})
    return hits

def main():
    fd=pathlib.Path(sys.argv[1]).read_bytes(); out=pathlib.Path(sys.argv[2]); out.mkdir(exist_ok=True)
    if len(fd)!=35611176 or sha(fd)!='5fc3f0eab82755b04b6cf98398281c72f21c7af83a5430666e925e3201a88dff':raise ValueError('unexpected FD')
    p=0x1388408;n=int.from_bytes(fd[p:p+3],'little');off=struct.unpack_from('<H',fd,p+20)[0]
    if fd[p+3]!=2 or uuid.UUID(bytes_le=fd[p+4:p+20])!=uuid.UUID('ee4e5898-3914-4259-9d6e-dc7bd79403cf') or not 24<=off<n<=len(fd)-p:raise ValueError('unexpected section')
    decoder=lzma.LZMADecompressor(format=lzma.FORMAT_ALONE,memlimit=128*1024**2); decoded=decoder.decompress(fd[p+off:p+n],max_length=64*1024**2+1)
    if not decoder.eof or decoder.unused_data or len(decoded)>64*1024**2:raise ValueError('incomplete or oversized stream')
    (out/'decoded-main.bin').write_bytes(decoded)
    report={'fd':{'bytes':len(fd),'sha256':sha(fd),'volumes':scan(fd)},'decoded':{'bytes':len(decoded),'sha256':sha(decoded),'carrier':{'fd_offset':p,'section_size':n,'compressed_offset':p+off,'compressed_size':n-off},'volumes':scan(decoded)}}
    print(json.dumps(report,indent=2))
if __name__=='__main__':main()
