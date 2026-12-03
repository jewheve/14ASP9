#!/usr/bin/env python3
"""Compose the complete original SCI2 caller and ordinary APOB query offline."""
import argparse
import ctypes as c
import hashlib,json,struct,subprocess,tempfile
from itertools import product
from pathlib import Path
from verify_amd_soc_apob_query import (CPU as QueryCPU,Trace,Blob,FUNCTIONS as QUERY_FUNCTIONS,
    SOC,BASE,CORE,CORE_BASE,GET,BLOB,ARENA,GUARD,SYN_STACK,apob_hob,blob_fixture,arena_fixture,model_arena,Arena)
from verify_amd_soc_sci2 import (FUNCTIONS as SCI_FUNCTIONS,CREATE_ENTRY,END,INDEX,RECORD,
    ZERO_WRAP,ZERO,CREATE,CreateResult,GUID as SCI_GUID,GUID_VA)
from verify_amd_soc_heap import COPY,MOVE,make_arena,state_fixture
from verify_pei_core_relocation import SERVICES,STATE
from verify_spd_cache_read import ROOT,code_ranges,need
from verify_pmf7 import pinned
from verify_apob_memory_map import check_llvm

FUNCTIONS={**SCI_FUNCTIONS,**QUERY_FUNCTIONS,COPY-BASE:0x09bd1693-BASE,MOVE-BASE:0x09bd0ed9-BASE}
RANGES=tuple(FUNCTIONS.items())
CORE_FUNCTIONS={GET-CORE_BASE:CREATE-CORE_BASE,CREATE-CORE_BASE:0x09b043c9-CORE_BASE}
CORE_RANGES=tuple(CORE_FUNCTIONS.items())
PPI,LOCATE,EXT,LEGACY=0x3600,0x360c,0x3610,0x3614
FRAME=SYN_STACK-0x84
EFI_DEVICE=0x80000007
PPI_GUID=0x09bd9880

class Provider(c.Structure):
    _fields_=[(name,c.c_uint32) for name in ('locate_status','extended_status','legacy_status',
        'extended_first','legacy_first','extended_second_length','extended_flag_count','legacy_reported_length')]+[
        ('extended_second',c.c_uint8*2),('legacy_second',c.c_uint8*2),
        ('extended_flags',c.c_uint8*16),('legacy_flag',c.c_uint8)]

class Result(c.Structure):
    _fields_=[('status',c.c_uint32),('creation',CreateResult),('selection_status',c.c_uint32),
        ('selected',c.c_uint32),('query',Trace),('locate_called',c.c_bool),('extended_called',c.c_bool),
        ('legacy_called',c.c_bool),('first_copy_bytes',c.c_uint32),('second_copy_bytes',c.c_uint32)]
    def snapshot(self):
        return (self.status,self.creation.snapshot(),self.selection_status,self.selected,
                self.query.snapshot(),self.locate_called,self.extended_called,self.legacy_called,
                self.first_copy_bytes,self.second_copy_bytes)

class CPU(QueryCPU):
    def __init__(self,code,soc,core,state,arena,provider):
        super().__init__(code,soc,core,state,arena)
        self.provider=provider
        self.provider_calls=[]
        self.selection_status=0;self.selected=0;self.query_requested=False
        self.store(SERVICES+0x20,LOCATE,4);self.store(PPI+4,LEGACY,4);self.store(PPI+8,EXT,4)
    def call(self,target):
        p=self.provider;sp=self.r['esp']
        if target==LOCATE:
            args=tuple(self.load(sp+4*i,4) for i in range(5))
            need(args==(STATE+4,PPI_GUID,0,0,FRAME+0x24),'unexpected SCI2 LocatePpi request')
            self.provider_calls.append('locate')
            if not (p.locate_status&0x80000000):
                self.store(args[4],PPI,4)
            self.r['eax']=p.locate_status
        elif target==EXT:
            args=tuple(self.load(sp+4*i,4) for i in range(9))
            need(args==(STATE+4,0,FRAME+0x18,FRAME+0x30,FRAME+0x44,FRAME+0x1c,
                        FRAME+0x20,FRAME+0x34,FRAME+0x14),'unexpected extended provider args')
            need(self.load(args[5],4)==64 and self.load(args[8],4)==16,'wrong provider capacity')
            self.provider_calls.append('extended')
            self.store(args[2],p.extended_first,4);self.store(args[3],0,4)
            self.mem[args[4]:args[4]+2]=bytes(p.extended_second)
            self.store(args[5],p.extended_second_length,4);self.store(args[6],0,4)
            self.mem[args[7]:args[7]+16]=bytes(p.extended_flags)
            self.store(args[8],p.extended_flag_count,4);self.r['eax']=p.extended_status
        elif target==LEGACY:
            args=tuple(self.load(sp+4*i,4) for i in range(7))
            need(args==(STATE+4,0,FRAME+0x18,FRAME+0x30,FRAME+0x44,FRAME+0x20,FRAME+0x34),
                 'unexpected legacy provider args')
            need(self.load(args[5],4)==64,'wrong legacy capacity')
            self.provider_calls.append('legacy')
            self.store(args[2],p.legacy_first,4);self.store(args[3],0,4)
            self.mem[args[4]:args[4]+2]=bytes(p.legacy_second)
            self.store(args[5],p.legacy_reported_length,4)
            self.store(args[6],p.legacy_flag,1);self.r['eax']=p.legacy_status
        elif target in (INDEX,RECORD,ZERO_WRAP,ZERO):
            self.push(self.pc);self.pc=target
        else:
            super().call(target)
    def step(self):
        if self.pc==0x09bd138d:
            self.query_requested=True
        elif self.pc==0x09bd1392:
            self.selection_status=self.r['eax'];self.selected=self.load(FRAME+0x28,4)
        end,op,args=self.code[self.pc]
        if self.pc in (0x09bd0ef4,0x09bd0ef8):
            self.visited.add(self.pc);width=4 if self.pc==0x09bd0ef4 else 1
            length=self.r['ecx']*width;dst=self.r['edi']
            need(not self.df and self.in_span(dst,length) and length<=0x1000,'SCI2 zero outside arena')
            self.mem[dst:dst+length]=bytes(length)
            self.r['edi']+=length;self.r['ecx']=0;self.pc=end
        elif op=='imul' and len(args)==2:
            self.visited.add(self.pc);self.write(args[0],self.read(args[0])*self.read(args[1]));self.pc=end
        elif op in ('sete','setne'):
            self.visited.add(self.pc);self.write(args[0],int(self.z if op=='sete' else not self.z));self.pc=end
        else:
            super().step()
    def full(self):
        status=self.run(CREATE_ENTRY,(),{'ecx':STATE+4})
        need(len(self.creates)==1,'wrong SCI2 create count')
        kind,length,created,address=self.creates[0]
        need((kind,length)==(4,231),'wrong SCI2 create request')
        creation=(0 if self.query_requested else status,created,address,address+24 if self.query_requested else 0,self.query_requested)
        n0=n1=0
        if self.copy_events:
            need(len(self.copy_events)==2,'wrong SCI2 copy count')
            dest,src,n0=self.copy_events[0]
            need((dest,src)==(address+24+0x5c,FRAME+0x18),'wrong first bitmap copy')
            dest,src,n1=self.copy_events[1]
            need((dest,src)==(address+24+0x5d,FRAME+0x44),'wrong second bitmap copy')
        return (status,creation,self.selection_status,self.selected,self.trace(),
                'locate' in self.provider_calls,'extended' in self.provider_calls,'legacy' in self.provider_calls,n0,n1)

def record(mode,group=3,kind=3,instance=0):
    r=bytearray([0xff])*0x70
    struct.pack_into('<IIII',r,0,group,kind,instance,len(r))
    # Ordinary provider topology bytes, not observed physical data.
    g=0x30; r[g]=0xff if mode==0 else 0 if mode!=2 else 99
    for j in range(2):
        q=g+1+j*0x19;r[q]=0xff if mode==3 and j==1 else j
        for k in range(8):
            i=q+1+k*3;r[i]=0xff if mode==3 and k%3==0 else k
            r[i+1]=0;r[i+2]=(k+j+mode)%2
    return bytes(r)
def raw_blob(records,version=5):
    body=b''.join(records)
    return struct.pack('<IIII',0x424f5041,version,16+len(body),16)+body
def make_input(rows,raw,space):
    a=bytearray(make_arena(rows,space,0x6000));off=GUARD+BLOB-ARENA
    a[off:off+len(raw)]=raw;return bytes(a)
def provider(locate,extended,legacy,i):
    p=Provider()
    p.locate_status=locate;p.extended_status=extended;p.legacy_status=legacy
    p.extended_first=(0,1,0x100,0xff)[i%4];p.legacy_first=(0xff,0,1,0x100)[i%4]
    p.extended_second_length=(0,1,2,3,0xffffffff)[i%5]
    p.extended_flag_count=(0,1,4,16)[(i//5)%4];p.legacy_reported_length=(0,1,2,64)[i%4]
    p.extended_second[:]=(0x55,0xaa) if i%2 else (0xff,0)
    p.legacy_second[:]=(0,0xff) if i%2 else (0xaa,0x55)
    p.extended_flags[:]=bytes([0])*16
    if i%3==1:p.extended_flags[0]=3
    if i%3==2:p.extended_flags[3]=2
    p.legacy_flag=(0,2)[i%2]
    return p

def provider_references(inv,llvm):
    """Identify other statically known consumers, not a provider installation."""
    inventory_sha='e8ff8bb588a9502713d3802ce3b1802d238d890d65becda73ee31f2c02f52546'
    rows=json.loads(pinned(inv/'pe.json',inventory_sha))
    need(len(rows)==len({r['sha256'] for r in rows})==489,'wrong PE inventory')
    key=bytes.fromhex('ff3bcf6e3694e349b33374dfcac7b904')
    found=[]
    for r in rows:
        image=pinned(inv/'local-only/pe'/f"{r['sha256']}.efi",r['sha256'])
        offsets=[];start=0
        while (offset:=image.find(key,start))>=0:
            offsets.append(offset);start=offset+1
        if offsets:
            found.append({'name':r['name'],'image_sha256':r['sha256'],'offsets':offsets})
    expect={
        SOC:[0x8c20],
        'a14e60ca9802c59d18fce0abcbcfc4c9060954e286c8943dd54bba1092a9a351':[0x7650]}
    need({r['image_sha256']:r['offsets'] for r in found}==expect,'unexpected provider GUID references')
    digest=next(x for x in expect if x!=SOC)
    base=0x09c04fe0;path=inv/'local-only/pe'/f'{digest}.efi';image=pinned(path,digest)
    ranges=tuple((a-base,z-base) for a,z in ((0x09c05984,0x09c05998),(0x09c070cf,0x09c070e1)))
    code=code_ranges(path,image,base,ranges);check_llvm(code,image,llvm,base)
    for push,call in ((0x09c0598f,0x09c05995),(0x09c070d8,0x09c070de)):
        need(code[push][1:]==('push',('0x9c0c630',)) and
             code[call][1:]==('call',('dword ptr [eax+0x20]',)),'other GUID reference is not reviewed LocatePpi call')
    return {'inventory_images':len(rows),'inventory_sha256':inventory_sha,'guid_matches':found,
            'ccx_locate_ppi_call_rvas':[0x09c05995-base,0x09c070de-base],
            'ccx_instruction_starts_crosschecked':len(code),
            'scope':'Known pinned PE byte matches and two CCX LocatePpi consumers. No provider installation or runtime response identified.'}

def compare(inv,llvm,source_root):
    socpath=inv/'local-only/pe'/f'{SOC}.efi';corepath=inv/'local-only/pe'/f'{CORE}.efi'
    soc=pinned(socpath,SOC);core=pinned(corepath,CORE)
    need(soc[GUID_VA-BASE:GUID_VA-BASE+16]==SCI_GUID and
        soc[PPI_GUID-BASE:PPI_GUID-BASE+16]==bytes.fromhex('ff3bcf6e3694e349b33374dfcac7b904'),'wrong pinned SCI2 GUIDs')
    sc=code_ranges(socpath,soc,BASE,RANGES);check_llvm(sc,soc,llvm,BASE)
    cc=code_ranges(corepath,core,CORE_BASE,CORE_RANGES);check_llvm(cc,core,llvm,CORE_BASE)
    code={**sc,**cc};state=state_fixture();visited=set();digest=hashlib.sha256()
    counts={};routes={'create_failure':0,'locate_failure':0,'extended':0,'legacy':0,'legacy_failure':0}
    with tempfile.TemporaryDirectory(prefix='sci2-full-') as tmp:
        fns=[]
        for opt in ('-O0','-O2'):
            lib=Path(tmp)/('full'+opt+'.so')
            subprocess.run(['gcc',opt,'-std=c11','-Wall','-Wextra','-Werror','-Wconversion','-pedantic',
                '-fsanitize=undefined','-fno-sanitize-recover=undefined','-shared','-fPIC','-I',str(source_root/'include'),'-I',str(ROOT/'include'),
                str(source_root/'models/amd_soc_sci2_full.c'),*[str(ROOT/'models'/n) for n in
                    ('amd_soc_sci2.c','amd_soc_apob_query.c','pei_core_guid.c','pei_core_hob.c','apob_hob_build.c')],'-o',str(lib)],check=True)
            f=c.CDLL(str(lib)).amd_soc_sci2_full_model
            f.argtypes=[c.POINTER(Arena),c.POINTER(Blob),c.POINTER(Provider),c.POINTER(Result)]
            f.restype=c.c_bool;fns.append(f)
        cases=[]
        for mode,prefix,space,ls,es,fs in product(range(4),(False,True),(232,512),(0,1,0x8000000e),(0,1,EFI_DEVICE),(0,1,0x80000003)):
            raw=raw_blob(([record(1,9)] if prefix else [])+[record(mode)])
            cases.append(((apob_hob(),),raw,space,ls,es,fs))
        for mode,space in product(range(4),(0,231)):
            cases.append(((apob_hob(),),raw_blob([record(mode)]),space,0,0,0))
        unusable=(
            ((),raw_blob([record(1)])),
            ((apob_hob(0),),raw_blob([record(1)])),
            ((apob_hob(),),raw_blob([record(1),record(2)])),
            ((apob_hob(),),raw_blob([record(1,9)])),
            ((apob_hob(),),raw_blob([record(1)],version=4)),
            ((apob_hob(),),struct.pack('<I',0)+raw_blob([record(1)])[4:]),
            ((apob_hob(),),raw_blob([record(1)])[:8]+struct.pack('<I',0)+raw_blob([record(1)])[12:]),
            ((apob_hob(),),raw_blob([record(1)])[:8]+struct.pack('<I',0xffffffff)+raw_blob([record(1)])[12:]))
        for (rows,raw),ls,space in product(unusable,(0,0x8000000e),(0,232,512)):
            cases.append((rows,raw,space,ls,EFI_DEVICE,EFI_DEVICE))
        special={}
        # Orthogonal response-boundary cases, rather than relying only on
        # the modulo schedule in the status cross-product.
        for mode,length,count,flag_pattern,first in product((1,3),(0,1,2,3,0xffffffff),
                                                      (0,1,4,16),(0,1,2),(0,1)):
            p=provider(0,1,0,0)
            p.extended_first=first;p.extended_second_length=length;p.extended_flag_count=count
            p.extended_flags[:]=bytes(16)
            if flag_pattern==1:p.extended_flags[0]=3
            if flag_pattern==2:p.extended_flags[15]=7
            special[len(cases)]=p
            cases.append(((apob_hob(),),raw_blob([record(mode)]),232,0,1,0))
        for mode,length,flag,first in product((1,3),(0,1,2,64),(0,2),(0,1)):
            p=provider(1,EFI_DEVICE,1,0)
            p.legacy_first=first;p.legacy_reported_length=length;p.legacy_flag=flag
            special[len(cases)]=p
            cases.append(((apob_hob(),),raw_blob([record(mode)]),232,1,EFI_DEVICE,1))
        for i,(rows,raw,space,ls,es,fs) in enumerate(cases):
            p=special.get(i) or provider(ls,es,fs,i);arena=make_input(rows,raw,space)
            cpu=CPU(code,soc,core,state,arena,p);expected=cpu.full();out=cpu.arena_bytes()
            need(cpu.state_bytes()==state,'SCI2 private state differs')
            visited.update(cpu.visited)
            k=hex(expected[0]);counts[k]=counts.get(k,0)+1
            route='create_failure' if not expected[1][-1] else 'locate_failure' if not expected[6] else ('legacy_failure' if expected[7] and expected[0] else 'legacy' if expected[7] else 'extended')
            routes[route]+=1
            digest.update(repr((space,bytes(p),expected,hashlib.sha256(out).hexdigest())).encode())
            for f in fns:
                ab,a=model_arena(arena,ARENA)
                bb=(c.c_uint8*len(raw)).from_buffer_copy(raw);blob=Blob(bb,len(raw),BLOB);r=Result()
                need(f(c.byref(a),c.byref(blob),c.byref(p),c.byref(r)) and
                     (r.snapshot(),bytes(ab))==(expected,out) and bytes(bb)==raw,
                     'SCI2 full differs '+repr((i,ls,es,fs,r.snapshot(),expected)))
        for f in fns:
            raw=raw_blob([record(1)]);arena=make_input((),raw,232)
            ab,a=model_arena(arena,ARENA);bb=(c.c_uint8*len(raw)).from_buffer_copy(raw);blob=Blob(bb,len(raw),BLOB)
            r=Result();p=provider(0,0,0,0)
            need(not f(c.byref(a),c.byref(blob),c.byref(p),c.byref(r)) and r.creation.query_requested and r.selected==0,
                 'missing selected record host guard')
            raw=raw_blob([record(1)]);arena=make_input((apob_hob(),),raw,232)
            ab,a=model_arena(arena,ARENA);bb=(c.c_uint8*len(raw)).from_buffer_copy(raw);blob=Blob(bb,len(raw),BLOB)
            p=provider(0,0,0,0);p.extended_flag_count=17
            need(not f(c.byref(a),c.byref(blob),c.byref(p),c.byref(r)) and r.creation.query_requested,
                 'excess provider flag count host guard')
            short=struct.pack('<IIII',3,3,0,16);raw=raw_blob([short]);arena=make_input((apob_hob(),),raw,232)
            ab,a=model_arena(arena,ARENA);bb=(c.c_uint8*len(raw)).from_buffer_copy(raw);blob=Blob(bb,len(raw),BLOB)
            p=provider(0,0,0,0)
            need(not f(c.byref(a),c.byref(blob),c.byref(p),c.byref(r)) and r.selected!=0,
                 'short topology record host guard')
    selected={pc for pc in sc if CREATE_ENTRY<=pc<END}
    return {'image_sha256':SOC,'core_image_sha256':CORE,'ranges':RANGES,'core_ranges':CORE_RANGES,
        'builds':['-O0','-O2'],'cases_per_build':len(cases),'status_counts_per_build':counts,'provider_routes_per_build':routes,
        'host_bounds_cases_per_build':3,'soc_instruction_starts':len(sc),'core_instruction_starts':len(cc),
        'instruction_starts':len(code),'visited_instruction_starts':len(visited),
        'caller_instruction_starts':len(selected),'caller_visited_instruction_starts':len(selected&visited),
        'unvisited_caller_rvas':sorted(x-BASE for x in selected-visited),
        'unvisited_soc_rvas':sorted(x-BASE for x in set(sc)-visited),
        'unvisited_core_rvas':sorted(x-CORE_BASE for x in set(cc)-visited),
        'fixture_projection_sha256':digest.hexdigest(),'provider_reference_scan':provider_references(inv,llvm),
        'scope':'Complete ordinary SCI2 caller with native APOB selection, HOB services, copy/zero and index dependencies; external provider/diagnostic responses synthetic, no hardware or target execution.'}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('inventory',type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'));a=p.parse_args()
    print(json.dumps(compare(a.inventory,a.llvm_library,Path(__file__).resolve().parents[1]),indent=2))
if __name__=='__main__':main()
