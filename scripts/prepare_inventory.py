#!/usr/bin/env python3
"""Hash-checked offline PE/DEPEX inventory; optional local-only PE and AML extraction."""
import argparse, collections, hashlib, json, lzma, pathlib, struct, subprocess, tempfile, uuid, zlib, re

def sha(b): return hashlib.sha256(b).hexdigest()
def require(ok,msg):
    if not ok: raise ValueError(msg)
def checked(b,h):
    require(sha(b)==h,'hash mismatch'); return b
def u16(b,p):return struct.unpack_from('<H',b,p)[0]
def u32(b,p):return struct.unpack_from('<I',b,p)[0]
def read_json(p):return json.loads(p.read_text())
def section_data(b,s):
    p,n=s['offset'],s['length']; require(0<=p<=len(b)-n and n>=4,'section bounds')
    k=int.from_bytes(b[p:p+3],'little'); header=8 if k==0xffffff else 4
    require((u32(b,p+4) if header==8 else k)==n and b[p+3]==s['type'],'section header mismatch')
    return b[p+header:p+n],p+header

def pe(b):
    require(len(b)>=64 and b[:2]==b'MZ','MZ'); p=u32(b,60); require(p+24<=len(b) and b[p:p+4]==b'PE\0\0','PE')
    m,n,_,_,_,sz,_=struct.unpack_from('<HHIIIHH',b,p+4); o=p+24; magic=u16(b,o)
    require((m,magic) in ((0x14c,0x10b),(0x8664,0x20b)) and 0<n<=96 and o+sz+40*n<=len(b),'COFF')
    d=o+(112 if magic==0x20b else 96); require(d<=o+sz,'optional header')
    base=struct.unpack_from('<Q' if magic==0x20b else '<I',b,o+(24 if magic==0x20b else 28))[0]
    count=u32(b,d-4);require(count<=(o+sz-d)//8,'directory count')
    dirs=[list(struct.unpack_from('<II',b,d+8*i)) for i in range(count)]
    ss=[]
    for i in range(n):
        q=o+sz+40*i;v,va,r,rp=struct.unpack_from('<IIII',b,q+8);flags=u32(b,q+36)
        require(not r or rp+r<=len(b),'raw section out of bounds')
        ss.append(dict(name=b[q:q+8].rstrip(b'\0').decode('ascii','replace'),rva=va,virtual_size=v,file_offset=rp,raw_size=r,executable=bool(flags&0x20000000)))
    entry=u32(b,o+16);image_size=u32(b,o+56);headers=u32(b,o+60)
    require(headers<=len(b),'header bounds')
    def mapped(rva,size,executable=False):
        for s in ss:
            x=rva-s['rva']
            if 0<=x and x+size<=s['raw_size'] and (not executable or s['executable']):return s['file_offset']+x
        return None
    entryoff=mapped(entry,1,True) if entry else None
    rt=[];issues=[]
    if m==0x8664 and len(dirs)>3 and dirs[3][1]:
        va,z=dirs[3];q=mapped(va,z)
        if q is None or z%12:issues.append('exception directory not fully mapped or not multiple of 12')
        else:
            for off in range(q,q+z,12):
                a,e,u=struct.unpack_from('<III',b,off)
                valid=a<e and mapped(a,e-a,True) is not None and mapped(u,1) is not None
                rt.append([a,e,u,valid])
    return dict(machine=m,entry_rva=entry,entry_file_offset=entryoff,image_base=base,image_size=image_size,subsystem=u16(b,o+68),sections=ss,directories=dirs,runtime_function_records=rt,issues=issues)

def depex(b,t):
    # PI postfix grammar. BEFORE/AFTER may optionally carry END; record form explicitly.
    if not b:raise ValueError('empty expression')
    if b[0] in (0,1):
        require(t!=27 and len(b) in (17,18) and (len(b)==17 or b[17]==8),'ordering expression')
        return dict(kind=('BEFORE','AFTER')[b[0]],target=str(uuid.UUID(bytes_le=b[1:17])),end_opcode=len(b)==18,postfix=[])
    p=0;depth=0;tokens=[];sor=False
    while p<len(b):
        op=b[p];p+=1
        if op==9:
            require(t==19 and p==1,'misplaced SOR');sor=True
        elif op==2:
            require(p+16<=len(b),'truncated GUID');tokens.append(str(uuid.UUID(bytes_le=b[p:p+16])));p+=16;depth+=1
        elif op in (3,4,5):
            require(depth>=(1 if op==5 else 2),'stack underflow');depth-=int(op!=5);tokens.append({3:'AND',4:'OR',5:'NOT'}[op])
        elif op in (6,7):depth+=1;tokens.append('TRUE' if op==6 else 'FALSE')
        elif op==8:
            require(depth==1 and p==len(b),'invalid END');return dict(kind='BOOLEAN',schedule_on_request=sor,postfix=tokens)
        else:raise ValueError('unknown opcode')
    raise ValueError('missing END')

def main():
    ap=argparse.ArgumentParser();ap.add_argument('fd',type=pathlib.Path);ap.add_argument('main_index',type=pathlib.Path);ap.add_argument('amd_index',type=pathlib.Path);ap.add_argument('acpi_index',type=pathlib.Path);ap.add_argument('output',type=pathlib.Path);ap.add_argument('--local-extract',action='store_true');ap.add_argument('--check-objdump',action='store_true');a=ap.parse_args()
    fd=checked(a.fd.read_bytes(),'5fc3f0eab82755b04b6cf98398281c72f21c7af83a5430666e925e3201a88dff')
    main_idx=read_json(a.main_index);amd=read_json(a.amd_index);acpi=read_json(a.acpi_index)
    dec=lzma.LZMADecompressor(format=lzma.FORMAT_ALONE,memlimit=128*1024**2);b=dec.decompress(fd[20481056:20481056+8059638],max_length=64*1024**2+1)
    require(dec.eof and not dec.unused_data,'main LZMA framing');checked(b,main_idx['input']['sha256']);checked(b,'6f7266ae5c789447fa0b48d1bcaaa8c3e78131abc6483c9e510986b6eee8704a')
    streams={'FD':fd,'decoded-main':b}
    for c in amd['carriers']:
        par=streams[c['parent']];p=c['data_offset'];z=c['compressed_size'];require(0<=p<=len(par)-z,'carrier bounds')
        checked(par[c['offset']:c['offset']+c['section_size']],c['carrier_sha256'])
        if c['guid']=='991efac0-e260-416b-a4b8-3b153072b804':dec=zlib.decompressobj();data=dec.decompress(par[p:p+z],64*1024**2+1);require(not dec.unconsumed_tail,'zlib limit')
        elif c['guid']=='ee4e5898-3914-4259-9d6e-dc7bd79403cf':dec=lzma.LZMADecompressor(format=lzma.FORMAT_ALONE,memlimit=128*1024**2);data=dec.decompress(par[p:p+z],max_length=64*1024**2+1)
        else:raise ValueError('unsupported carrier')
        require(dec.eof and not dec.unused_data and len(data)==c['decoded_size'],'carrier framing');checked(data,c['decoded_sha256'])
        if c['child'] in streams:require(streams[c['child']]==data,'duplicate mismatch')
        streams[c['child']]=data
    out=a.output;out.mkdir(exist_ok=False); images=[];deps=[];files=[];err=[]
    def add_pe(sid,guid,fo,name,s):
        data,offset=section_data(streams[sid],s);h=sha(data);p=pe(data)
        rec=dict(stream=sid,ffs_guid=guid,ffs_offset=fo,name=name,offset=offset,length=len(data),sha256=h,**p)
        images.append(rec)
        if a.local_extract or a.check_objdump:
            with tempfile.TemporaryDirectory() as t:
                pp=pathlib.Path(t)/'image.efi';pp.write_bytes(data)
                if a.check_objdump:
                    proc=subprocess.run(['objdump','-f','-p',str(pp)],capture_output=True,text=True,timeout=15)
                    entry=re.search(r'AddressOfEntryPoint\s+([0-9a-fA-F]+)',proc.stdout);base=re.search(r'ImageBase\s+([0-9a-fA-F]+)',proc.stdout)
                    require(proc.returncode==0 and entry and base and int(entry[1],16)==p['entry_rva'] and int(base[1],16)==p['image_base'] and ('pei-x86-64' if p['machine']==0x8664 else 'pei-i386') in proc.stdout,'objdump disagreement '+h)
                if a.local_extract:
                    dst=out/'local-only'/'pe';dst.mkdir(parents=True,exist_ok=True);(dst/(h+'.efi')).write_bytes(data)
    def walk(sid,f):
        raw=streams[sid];checked(raw[f['offset']:f['offset']+f['length']],f['sha256']);ss=f['sections'];name=None
        for s in ss:
            data,_=section_data(raw,s)
            if s['type']==21:name=data.decode('utf-16le').rstrip('\0')
        files.append(dict(stream=sid,offset=f['offset'],guid=f['guid'],name=name,type=f['type'],length=f['length'],sha256=f['sha256']))
        for s in ss:
            if s['type']==16:add_pe(sid,f['guid'],f['offset'],name,s)
            if s['type'] in (19,27,28):
                data,p=section_data(raw,s);record=dict(stream=sid,ffs_guid=f['guid'],name=name,offset=p,length=len(data),sha256=sha(data),section_type=s['type'])
                try:record.update(depex(data,s['type']))
                except ValueError as e:record['error']=str(e);err.append(record)
                deps.append(record)
    for v in main_idx['volumes']:
        for f in v['files']:walk('decoded-main',f)
    for sid,ff in amd['volumes'].items():
        for f in ff:walk(sid,f)
    for image in amd['images']:
        sid=image['stream']
        if sid in amd['volumes']:continue
        for s in amd['loose_sections'][sid]:
            if s['type']==16:add_pe(sid,image['ffs_guid'],image['ffs_offset'],image['name'],s)
    require(len(images)==489 and len({i['sha256'] for i in images})==489,'image count')
    expected={p['sha256'] for i in amd['images'] for p in i['pe']};require(expected=={i['sha256'] for i in images if i['machine']==0x14c},'AMD image set mismatch')
    for table in acpi:
        data=checked(b[table['offset']:table['offset']+table['length']],table['sha256']);require(sum(data)%256==0 and u32(data,4)==len(data),'ACPI framing')
        if a.local_extract:
            dst=out/'local-only'/'aml';dst.mkdir(parents=True,exist_ok=True);(dst/(table['sha256']+'.aml')).write_bytes(data)
    for name,value in [('pe',images),('ffs',files),('depex',deps),('acpi',acpi)]:
        (out/(name+'.json')).write_text(json.dumps(value,indent=2)+'\n')
    summary=dict(images=len(images),machines=dict(collections.Counter(hex(i['machine']) for i in images)),ffs=len(files),depex=len(deps),depex_kinds=dict(collections.Counter(x.get('kind','ERROR') for x in deps)),depex_types=dict(collections.Counter(str(x['section_type']) for x in deps)),depex_errors=len(err),unique_dependency_guids=len({t for x in deps for t in x.get('postfix',[]) if len(t)==36}),runtime_function_records=sum(len(i['runtime_function_records']) for i in images),valid_runtime_function_records=sum(r[3] for i in images for r in i['runtime_function_records']),images_with_runtime_functions=sum(bool(i['runtime_function_records']) for i in images),entry_mapped=sum(i['entry_file_offset'] is not None for i in images),executable_raw_bytes=sum(s['raw_size'] for i in images for s in i['sections'] if s['executable']),acpi_candidates=len(acpi),objdump_header_checks=len(images) if a.check_objdump else 0,report_hashes={p.name:sha(p.read_bytes()) for p in sorted(out.glob('*.json'))})
    (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
