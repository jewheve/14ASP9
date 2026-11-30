#!/usr/bin/env python3
"""Read-only, hash-pinned inventory of the two AMD zlib carriers and nested PEI data."""
import collections, hashlib, json, lzma, pathlib, struct, sys, uuid, zlib
SHA='5fc3f0eab82755b04b6cf98398281c72f21c7af83a5430666e925e3201a88dff'
LIMIT=64*1024**2
ZGUID='991efac0-e260-416b-a4b8-3b153072b804'
LGUID='ee4e5898-3914-4259-9d6e-dc7bd79403cf'
def sha(b): return hashlib.sha256(b).hexdigest()
def require(x):
    if not x: raise ValueError('invalid or unexpected structure')
def u24(b,p): return int.from_bytes(b[p:p+3],'little')
def align(p,n): return (p+n-1)&-n
def sections(b,start,end):
    p=start; out=[]
    while p+4<=end:
        n=u24(b,p); t=b[p+3]; require(4<=n<=end-p and n!=0xffffff)
        out.append(dict(offset=p,length=n,type=t,sha256=sha(b[p:p+n])))
        p=align(p+n,4)
    require(p>=end or end-p<4)
    return out

def fv(b,start):
    n=struct.unpack_from('<Q',b,start+32)[0];h=struct.unpack_from('<H',b,start+48)[0]
    require(b[start+40:start+44]==b'_FVH' and 64<=h<=n<=len(b)-start and h%2==0)
    require(sum(struct.unpack_from('<'+'H'*(h//2),b,start))%65536==0)
    require(str(uuid.UUID(bytes_le=b[start+16:start+32]))=='8c8ce578-8a3d-4f1c-9935-896185c32dd3')
    p=start+align(h,8);end=start+n;out=[]
    while p+24<=end:
        if b[p:p+24]==b'\xff'*24: break
        sz=u24(b,p+20);t=b[p+18];require(24<=sz<=end-p and not b[p+19]&1)
        require((sum(b[p:p+24])-b[p+17]-b[p+23])%256==0)
        rec=dict(offset=p,length=sz,type=t,guid=str(uuid.UUID(bytes_le=b[p:p+16])),sha256=sha(b[p:p+sz]),sections=[])
        if t not in (1,240): rec['sections']=sections(b,p+24,p+sz)
        out.append(rec);p=start+align(p+sz-start,8)
    require(b[p:end]==b'\xff'*(end-p))
    return out

def guided(b,p,expected):
    n=u24(b,p); require(p+24<=p+n<=len(b) and b[p+3]==2 and str(uuid.UUID(bytes_le=b[p+4:p+20]))==expected)
    off=struct.unpack_from('<H',b,p+20)[0];require(24<=off<n)
    data=b[p+off:p+n]; rec=dict(offset=p,section_size=n,data_offset=p+off,carrier_sha256=sha(b[p:p+n]),guid=expected)
    if expected==ZGUID:
        require(len(data)>256 and data[:20]==bytes(20) and data[24:256]==bytes(232))
        size=struct.unpack_from('<I',data,20)[0];require(size==len(data)-256)
        d=zlib.decompressobj();out=d.decompress(data[256:],LIMIT+1)
        require(d.eof and not d.unused_data and not d.unconsumed_tail)
        rec['data_offset']+=256;rec['compressed_size']=size
    else:
        d=lzma.LZMADecompressor(format=lzma.FORMAT_ALONE,memlimit=128*1024**2);out=d.decompress(data,max_length=LIMIT+1)
        require(d.eof and not d.unused_data);rec['compressed_size']=len(data)
    require(len(out)<=LIMIT);rec.update(decoded_size=len(out),decoded_sha256=sha(out));return rec,out

def describe(b,ss):
    name=None;pes=[]
    for s in ss:
        p=s['offset'];data=b[p+4:p+s['length']]
        if s['type']==21: name=data.decode('utf-16le').rstrip('\0')
        if s['type']==16:
            require(data[:2]==b'MZ' and len(data)>=64);q=struct.unpack_from('<I',data,60)[0];require(q+24<=len(data) and data[q:q+4]==b'PE\0\0')
            pes.append(dict(offset=p+4,length=len(data),machine=hex(struct.unpack_from('<H',data,q+4)[0]),sha256=sha(data)))
    return dict(name=name,pe=pes)

def main():
    b=pathlib.Path(sys.argv[1]).read_bytes();require(sha(b)==SHA)
    ca,a=guided(b,0x1f87458,ZGUID);cb,copy=guided(b,0x20b7458,ZGUID);require(a==copy)
    streams={'amd-pei':a};carriers=[dict(parent='FD',child='amd-pei',**ca),dict(parent='FD',child='amd-pei',**cb)]
    volumes={};loose={};images=[]
    def walk(sid,data,base):
        records=fv(data,base);volumes[sid]=records
        for f in records:
            images.append(dict(stream=sid,ffs_stream=sid,ffs_guid=f['guid'],ffs_offset=f['offset'],**describe(data,f['sections'])))
            for sec in f['sections']:
                if sec['type']!=2: continue
                p=sec['offset'];r,d=guided(data,p,LGUID);child=f'{sid}-{p:x}';streams[child]=d;carriers.append(dict(parent=sid,child=child,**r))
                ss=sections(d,0,len(d));loose[child]=ss
                nested=[x for x in ss if x['type']==0x17]
                if nested:
                    require(len(nested)==1);walk(child,d,nested[0]['offset']+4)
                else: images.append(dict(stream=child,ffs_stream=sid,ffs_guid=f['guid'],ffs_offset=f['offset'],**describe(d,ss)))
    walk('amd-pei',a,0)
    out=dict(carriers=carriers,volumes=volumes,loose_sections=loose,images=[i for i in images if i['pe']])
    print(json.dumps(out,indent=2))
if __name__=='__main__': main()
