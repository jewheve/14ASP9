#!/usr/bin/env python3
"""Index exact GUID byte occurrences and bounded CodeView records; not provider proof."""
import collections, hashlib, json, pathlib, re, struct, sys, uuid

def sha(b): return hashlib.sha256(b).hexdigest()
def read(p): return json.loads(p.read_text())
def locate(image,off,n):
    for s in image['sections']:
        if s['file_offset']<=off and off+n<=s['file_offset']+s['raw_size']:
            return s['name'], s['rva']+off-s['file_offset'], s['executable']
    return None,None,None

def rva_to_file(image,rva,n):
    for s in image['sections']:
        if s['rva']<=rva and rva+n<=s['rva']+s['raw_size']:
            return s['file_offset']+rva-s['rva']
    return None

def debug(image,b):
    if len(image['directories'])<7 or not image['directories'][6][1]:return [],[]
    va,n=image['directories'][6];p=rva_to_file(image,va,n);out=[];issues=[]
    if p is None or n%28 or p+n>len(b):return [],['directory bounds']
    for q in range(p,p+n,28):
        _,_,_,_,t,size,rva,off=struct.unpack_from('<IIHHIIII',b,q)
        rec=dict(directory_file_offset=q,type=t,size=size)
        if t!=2:out.append(rec);continue
        if size<4 or not (0<off<=len(b)-size):issues.append('CodeView bounds');continue
        if rva and rva_to_file(image,rva,size)!=off:issues.append('CodeView RVA/file disagreement');continue
        data=b[off:off+size];signature=data[:4];start={b'NB10':16,b'RSDS':24,b'MTOC':20}.get(signature)
        rec.update(file_offset=off,signature=signature.hex(),sha256=sha(data))
        if start is None or start>=len(data):issues.append('unknown CodeView signature or short record')
        else:
            field=data[start:];name,sep,_=field.partition(b'\0')
            # Record only a safe basename, never a build-machine path or username.
            name=re.split(rb'[/\\]',name)[-1]
            if sep and re.fullmatch(rb'[A-Za-z0-9_.-]{1,160}',name) and name.lower().endswith(b'.pdb'):rec['pdb_basename']=name.decode('ascii')
            else:issues.append('no allowlisted PDB basename')
        out.append(rec)
    return out,issues

def main():
    root=pathlib.Path(sys.argv[1]);out=pathlib.Path(sys.argv[2]);out.mkdir(exist_ok=False)
    pe=read(root/'pe.json');deps=read(root/'depex.json');assert len(pe)==489 and len(deps)==472
    consumers=collections.defaultdict(list)
    for d in deps:
        for guid in sorted(set(t for t in d.get('postfix',[]) if len(t)==36)):
            consumers[guid].append(dict(ffs_guid=d['ffs_guid'],stream=d['stream'],name=d['name'],depex_offset=d['offset']))
    patterns={uuid.UUID(g).bytes_le:g for g in sorted(consumers)}
    assert len(patterns)==225
    regex=re.compile(b'(?=('+b'|'.join(re.escape(p) for p in patterns)+b'))')
    refs=collections.defaultdict(list);dbg=[]
    for i in pe:
        h=i['sha256'];b=(root/'local-only'/'pe'/(h+'.efi')).read_bytes()
        if len(b)!=i['length'] or sha(b)!=h:raise ValueError('image hash mismatch')
        matches=[]
        for p,g in patterns.items():
            q=b.find(p)
            while q>=0:
                matches.append((q,g));q=b.find(p,q+1)
        other=[(m.start(),patterns[m[1]]) for m in regex.finditer(b)]
        if sorted(matches)!=sorted(other):raise ValueError('independent occurrence scan differs')
        for off,g in sorted(matches):
            sec,rva,ex=locate(i,off,16)
            refs[g].append(dict(image_sha256=h,ffs_guid=i['ffs_guid'],name=i['name'],file_offset=off,section=sec,rva=rva,executable_section=ex))
        records,issues=debug(i,b)
        if records or issues:dbg.append(dict(image_sha256=h,name=i['name'],records=records,issues=issues))
    result=[dict(guid=g,consumers=consumers[g],literal_occurrences=refs[g]) for g in sorted(consumers)]
    (out/'dependency-xrefs.json').write_text(json.dumps(result,indent=2)+'\n')
    (out/'debug-index.json').write_text(json.dumps(dbg,indent=2)+'\n')
    rows=[r for d in dbg for r in d['records']]
    summary=dict(images=len(pe),guids=len(consumers),guids_with_literal_occurrences=sum(bool(refs[g]) for g in consumers),consumer_guid_pairs=sum(map(len,consumers.values())),literal_occurrences=sum(map(len,refs.values())),images_with_occurrences=len({r['image_sha256'] for rs in refs.values() for r in rs}),debug_images=len(dbg),debug_records=len(rows),debug_signatures=dict(collections.Counter(r.get('signature','other') for r in rows)),pdb_basename_records=sum('pdb_basename' in r for r in rows),debug_issue_count=sum(len(d['issues']) for d in dbg),report_hashes={p.name:sha(p.read_bytes()) for p in sorted(out.glob('*.json'))},scope='exact byte occurrences only; not executed references or proof of provider. Debug records are bounded metadata, not available symbols.')
    (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
