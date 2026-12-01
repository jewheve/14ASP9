#!/usr/bin/env python3
"""Two-engine linear-sweep evidence; seeds are NOT confirmed function boundaries."""
import argparse, concurrent.futures, hashlib, json, pathlib, re, subprocess
ROW=re.compile(r'^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s+)+)(\S.*)$')
def sha(b):return hashlib.sha256(b).hexdigest()
def disassemble(image,raw,path,cmd):
    run=subprocess.run(cmd+[str(path)],capture_output=True,text=True,timeout=90)
    if run.returncode:raise ValueError('disassembly failed')
    base=image['image_base'];sections=[s for s in image['sections'] if s['executable'] and s['raw_size']]
    result={};unmapped=0;invalid=0
    for line in run.stdout.splitlines():
        m=ROW.match(line)
        if not m:continue
        p=int(m[1],16)-base;data=bytes.fromhex(m[2]);n=len(data)
        for s in sections:
            off=p-s['rva']
            if 0<=off and off+n<=s['raw_size']:
                file_off=s['file_offset']+off
                if data!=raw[file_off:file_off+n]:raise ValueError('instruction bytes disagree with source')
                if p in result:raise ValueError('duplicate instruction address')
                op=m[3].split()[0].lower()
                if op in ('(bad)','<unknown>','.byte','(unknown)'):invalid+=1
                result[p]=(data,op);break
        else:unmapped+=1
    return result,unmapped,invalid

def inspect(args):
    root,i=args;h=i['sha256'];path=root/(h+'.efi');raw=path.read_bytes()
    if len(raw)!=i['length'] or sha(raw)!=h:raise ValueError('image hash mismatch')
    g,gu,gi=disassemble(i,raw,path,['objdump','-d','-w','-Mintel']);l,lu,li=disassemble(i,raw,path,['llvm-objdump','-d','--x86-asm-syntax=intel'])
    common={p for p in g if p in l and g[p][0]==l[p][0]};seeds={}
    def seed(p,kind):seeds.setdefault(p,set()).add(kind)
    if i['entry_file_offset'] is not None:seed(i['entry_rva'],'entry')
    for a,e,u,valid in i['runtime_function_records']:
        if valid:seed(a,'runtime_function')
    calls=0;resolved=0
    for p in common:
        b,op=g[p]
        if len(b)==5 and b[0]==0xe8 and op.startswith('call') and l[p][1].startswith('call'):
            calls+=1;t=p+5+int.from_bytes(b[1:],'little',signed=True)
            if t in common:seed(t,'direct_call');resolved+=1
    return dict(sha256=h,name=i['name'],machine=i['machine'],gnu_rows=len(g),llvm_rows=len(l),matching_rows=len(common),matching_bytes=sum(len(g[p][0]) for p in common),gnu_only_or_different=len(g)-len(common),llvm_only_or_different=len(l)-len(common),gnu_unmapped=gu,llvm_unmapped=lu,gnu_invalid=gi,llvm_invalid=li,direct_rel32_calls=calls,calls_to_common_boundary=resolved,seeds=[dict(rva=p,evidence=sorted(k),matched_boundary=p in common) for p,k in sorted(seeds.items())])

def main():
    p=argparse.ArgumentParser();p.add_argument('inventory',type=pathlib.Path);p.add_argument('output',type=pathlib.Path);p.add_argument('--jobs',type=int,default=2);p.add_argument('--start',type=int,default=0);p.add_argument('--stop',type=int);a=p.parse_args()
    images=json.loads((a.inventory/'pe.json').read_text())[a.start:a.stop];root=a.inventory/'local-only'/'pe';records=[];errors=[]
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1,min(a.jobs,4))) as pool:
        futures=[pool.submit(inspect,(root,i)) for i in images]
        for i,f in zip(images,futures):
            try:records.append(f.result())
            except Exception as e:errors.append(dict(sha256=i['sha256'],name=i['name'],error=str(e)))
    summary=dict(images_requested=len(images),images_completed=len(records),errors=errors,**{k:sum(i[k] for i in records) for k in ('gnu_rows','llvm_rows','matching_rows','matching_bytes','gnu_only_or_different','llvm_only_or_different','gnu_unmapped','llvm_unmapped','gnu_invalid','llvm_invalid','direct_rel32_calls','calls_to_common_boundary')},unique_seeds_per_image_sum=sum(len(i['seeds']) for i in records),note='Linear-sweep rows and call targets can be data or unreachable. Neither agreement nor seeds prove function starts, reachability, coverage or equivalence.')
    a.output.write_text(json.dumps(dict(summary=summary,images=records),indent=2)+'\n');print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
