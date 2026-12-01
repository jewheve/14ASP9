#!/usr/bin/env python3
"""Read-only PCD v7 metadata from the two hash-pinned decoded firmware streams.
No general variable contents exported; only the independently identified SPD count.
"""
import collections, hashlib, json, pathlib, struct, sys, uuid, zlib

SIG = uuid.UUID('3c7d193c-682c-4c14-a68f-552dea4f437e').bytes_le
NS = uuid.UUID('8b437a02-656e-47fc-96ad-d0dfab44ab60').bytes_le
TOKEN = 0x90000001
OFFSET_MASK = 0x00efffff  # Restrict to observed low-24-bit offsets; reject bit 29.
TYPE_MASK = 0xd0000000
DATUM_MASK = 0x0f000000
BOOL = 0x00100000
WIDTH = {0x01000000:1, 0x02000000:2, 0x04000000:4, 0x08000000:8}
TYPES = {0:'DATA', 0x10000000:'STRING'}


def sha(b): return hashlib.sha256(b).hexdigest()
def need(ok, reason):
    if not ok: raise ValueError(reason)
def read_int(b,p,n): return int.from_bytes(b[p:p+n], 'little')


def parse(b):
    need(len(b)>=80 and b[:16]==SIG, 'signature/header')
    ver, length, sku, all_size, uninit = struct.unpack_from('<IIQII',b,16)
    need(ver==7 and length==all_size==len(b) and length+uninit<0x1000000,'version/length')
    local, ex, guid, strings, sizes, skus, names = struct.unpack_from('<7I',b,40)
    nl, ne, ng = struct.unpack_from('<3H',b,68)
    need(0<ne<=nl and ng>0,'counts')
    need(80<=skus<ex<=local<=guid<=strings<=sizes<=length and names==0,'table order or name table')
    need(ex+8*ne<=local and local+4*nl<=guid and guid+16*ng<=strings,'table spans')
    sku_count=read_int(b,skus,8)
    need(sku_count>0 and skus+8*(sku_count+1)<=ex,'SKU span')
    sku_ids=[read_int(b,skus+8*(i+1),8) for i in range(sku_count)]
    need(sku==0 and sku_ids==[0],'unsupported SKU layout')
    gids=[b[guid+16*i:guid+16*(i+1)] for i in range(ng)]
    need(len(set(gids))==ng,'duplicate namespace')
    descriptors=[];storage=collections.Counter();data_types=collections.Counter()
    for i in range(nl):
        p=local+4*i;v=struct.unpack_from('<I',b,p)[0]
        need(v==read_int(b,p,4),'descriptor disagreement')
        kind=v&TYPE_MASK; dt=v&DATUM_MASK; boolean=bool(v&BOOL); off=v&OFFSET_MASK
        need(v==(kind|dt|(BOOL if boolean else 0)|off),'unknown descriptor flags')
        need(kind in TYPES and (dt in WIDTH or dt==0),'unsupported storage or datum type')
        need(not boolean or (kind==0 and dt==0x01000000),'boolean type')
        if kind==0:
            need(dt in WIDTH,'unsupported DATA pointer')
            width=WIDTH[dt];need(80<=off and off+width<=length+uninit,'DATA span')
            need(off+width<=length or off>=length,'DATA crosses initialized boundary')
            label='BOOL' if boolean else 'UINT'+str(width*8)
            state='initialized' if off<length else 'zero-initialized area'
        else:
            need(dt==0 and 80<=off and off+4<=strings,'STRING_HEAD span')
            idx=read_int(b,off,4);need(strings+idx<sizes,'STRING target bounds')
            width=4;label='POINTER';state='string-head'
        storage[TYPES[kind]]+=1;data_types[label]+=1
        descriptors.append(dict(local_token=i+1,descriptor_offset=p,storage=TYPES[kind],datum_type=label,offset=off,reference_width=width,state=state))
    mappings=[];seen=set();seen_locals=set()
    for i in range(ne):
        p=ex+i*8;tok,loc,g=struct.unpack_from('<IHH',b,p)
        need((tok,loc,g)==(read_int(b,p,4),read_int(b,p+4,2),read_int(b,p+6,2)),'map disagreement')
        need(1<=loc<=nl and g<ng and tok!=0,'map index')
        key=(g,tok);need(key not in seen and loc not in seen_locals,'duplicate mapping');seen.add(key);seen_locals.add(loc)
        mappings.append(dict(map_offset=p,external_token=tok,local_token=loc,guid_index=g))
    need(ne==nl and len(seen_locals)==nl,'not a complete DynamicEx mapping')
    matches=[m for m in mappings if gids[m['guid_index']]==NS and m['external_token']==TOKEN]
    need(len(matches)==1,'SPD token not unique')
    m=matches[0];d=descriptors[m['local_token']-1]
    need(d['storage']=='DATA' and d['datum_type']=='UINT8' and d['state']=='initialized','SPD token type')
    return dict(version=ver,length=length,sha256=sha(b),uninitialized_size=uninit,sku_ids=sku_ids,table_offsets=dict(local=local,ex_map=ex,guid=guid,strings=strings,sizes=sizes,sku=skus,names=names),counts=dict(local=nl,external=ne,namespaces=ng),storage_counts=dict(storage),datum_counts=dict(data_types),uninitialized_tokens=sum(d['state']=='zero-initialized area' for d in descriptors),guid_table=[str(uuid.UUID(bytes_le=g)) for g in gids],descriptors=descriptors,mappings=mappings,spd_count=dict(namespace=str(uuid.UUID(bytes_le=NS)),external_token=TOKEN,local_token=m['local_token'],value_offset=d['offset'],static_value=b[d['offset']]))


def amd_stream(fd):
    need(sha(fd)=='5fc3f0eab82755b04b6cf98398281c72f21c7af83a5430666e925e3201a88dff','FD hash')
    copies=[]
    for off in (0x1f87458,0x20b7458):
        d=zlib.decompressobj();v=d.decompress(fd[off+280:off+280+642620],3145729)
        need(d.eof and not d.unused_data and not d.unconsumed_tail and len(v)==3145728,'AMD zlib framing')
        copies.append(v)
    need(copies[0]==copies[1] and sha(copies[0])=='24ad83fe94b86283b917349434117a39951413c7952398fad7666116cdc4d302','AMD copy/hash mismatch')
    return copies[0]


def main():
    root=pathlib.Path(sys.argv[1]);fd=pathlib.Path(sys.argv[2]).read_bytes();out=pathlib.Path(sys.argv[3]);out.mkdir(exist_ok=False)
    amd=amd_stream(fd)
    specs=[('decoded-main',(root/'decoded-main.bin').read_bytes(),'6f7266ae5c789447fa0b48d1bcaaa8c3e78131abc6483c9e510986b6eee8704a',0x8ccdc,65936,'PcdSmmDxe','80cf7257-87ab-47f9-a3fe-d50b76d89541'),('amd-pei',amd,'24ad83fe94b86283b917349434117a39951413c7952398fad7666116cdc4d302',0x6c84,14944,'PcdPeim','9b3ada4f-ae56-4c24-8dea-f03b7558ae50')]
    result=[]
    for stream,b,h,p,n,module,g in specs:
        need(sha(b)==h,'stream hash')
        need(b.find(SIG)==p and b.find(SIG,p+1)==-1,'unexpected signature set')
        need(read_int(b,p-4,3)==n+4 and b[p-1]==0x19,'RAW section framing')
        r=parse(b[p:p+n]);result.append(dict(stream=stream,offset=p,module=module,ffs_guid=g,**r))
    need(all(r['spd_count']['static_value']==4 for r in result),'unexpected count')
    (out/'pcd-index.json').write_text(json.dumps(result,indent=2)+'\n')
    by_key=[{(r['guid_table'][m['guid_index']],m['external_token']):(r['descriptors'][m['local_token']-1]['storage'],r['descriptors'][m['local_token']-1]['datum_type']) for m in r['mappings']} for r in result]
    shared=set(by_key[0])&set(by_key[1]);need(all(by_key[0][k]==by_key[1][k] for k in shared),'cross-database type mismatch')
    cross=dict(shared_keys=len(shared),distinct_keys=len(set(by_key[0])|set(by_key[1])),matching_types=len(shared),shared_namespaces=len(set(result[0]['guid_table'])&set(result[1]['guid_table'])))
    summary=dict(cross_database=cross,databases=[{k:v for k,v in r.items() if k not in ('descriptors','mappings','guid_table')} for r in result],index_sha256=sha((out/'pcd-index.json').read_bytes()),scope='Static v7 metadata only; no general default values or runtime PCD state. String target bounds, not full pointer-size-table semantics.')
    (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2))
if __name__=='__main__': main()
