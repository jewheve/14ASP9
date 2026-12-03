#!/usr/bin/env python3
"""Compare the real AMD get-or-allocate caller with native heap services."""
import argparse
import ctypes as c
import hashlib,json,struct,subprocess,tempfile
from itertools import product
from pathlib import Path
from verify_amd_soc_heap import (HeapCPU,Result as AllocResult,FUNCTIONS as HEAP_FUNCTIONS,
    CORE_FUNCTIONS,CORE_RANGES,CORE,CORE_BASE,SOC,BASE,SYN_STACK,LARGE_CAPACITY,
    REQUEST,COPY,make_arena,layouts,heap_hob,model_arena,Arena,ARENA,GET,CREATE,state_fixture)
from verify_spd_cache_read import ROOT,code_ranges,need
from verify_pmf7 import pinned
from verify_apob_memory_map import check_llvm
ENTRY,DIAGNOSTIC=0x09bd4b99,0x09bd614a
FUNCTIONS={ENTRY-BASE:0x09bd4beb-BASE,**HEAP_FUNCTIONS}
RANGES=tuple(FUNCTIONS.items())
INITIAL_OUTPUT=0x87654321

class Result(c.Structure):
    _fields_=[('locate_status',c.c_uint32),('allocation_attempted',c.c_bool),
              ('returned',c.c_bool),('output_written',c.c_bool),
              ('diagnostic_code',c.c_uint32),('allocation',AllocResult)]
    def snapshot(self,output):
        return (self.locate_status,self.allocation_attempted,self.returned,self.output_written,
                self.diagnostic_code,self.allocation.snapshot(),output)

class CPU(HeapCPU):
    def __init__(self,code,soc,core,state,arena,diagnostic_return):
        super().__init__(code,soc,core,state,arena)
        self.diag_return=diagnostic_return
        self.diagnostics=[]
        self.located=None
        self.allocated=None
        self.output_written=False
        self.header_tail=0
    def call(self,target):
        if target==DIAGNOSTIC:
            self.diagnostics.append(self.r['ecx'])
            # External diagnostic boundary only; no target I/O or diagnostic body.
            self.r['eax']=self.diag_return
        else:
            if target==COPY:
                self.header_tail=self.load(self.r['edx']+14,2)
            super().call(target)
    def step(self):
        if self.pc==0x09bd4bb0:
            self.located=self.r['eax']
        elif self.pc==0x09bd4bcb:
            self.allocated=self.r['eax']
        elif self.pc==0x09bd4be3:
            self.output_written=True
        super().step()
    def get(self,handle,size,tail):
        self.store(SYN_STACK-54,tail,2)
        self.request(struct.pack('<I',INITIAL_OUTPUT))
        ret=self.run(ENTRY,(REQUEST,),{'ecx':handle,'edx':size})&255
        need(ret in (0,1) and self.located in (0,2),'unexpected wrapper status')
        need(self.gets==1+int(self.allocated is not None),'wrong lookup count')
        need(len(self.creates)<=1 and len(self.copy_events)<=1 and len(self.fill_events)<=1 and
             len(self.diagnostics)<=1,'wrong wrapper effects')
        ap=(0,)*8
        if self.allocated is not None:
            length,created,pointer=0,0,0
            if self.creates:
                _,length,created,pointer=self.creates[0]
            copy_bytes=0
            if self.copy_events:
                dst,src,copy_bytes=self.copy_events[0]
                need((dst,src,copy_bytes)==(pointer+24,SYN_STACK-68,size+16),'wrong nested copy')
            zero_bytes=0
            if self.fill_events:
                dst,zero_bytes,value=self.fill_events[0]
                need((dst,zero_bytes,value)==(pointer+40,size,0),'wrong nested fill')
            ap=(self.allocated,1,len(self.creates),length,created,pointer,copy_bytes,zero_bytes)
        diagnostic=self.diagnostics[0] if self.diagnostics else 0
        need(diagnostic==(0x70276 if self.allocated not in (None,0) else 0),'wrong diagnostic request')
        return (self.located,self.allocated is not None,bool(ret),self.output_written,
                diagnostic,ap,self.load(REQUEST,4))

def compare(inv,llvm):
    socpath=inv/'local-only/pe'/f'{SOC}.efi';corepath=inv/'local-only/pe'/f'{CORE}.efi'
    soc=pinned(socpath,SOC);core=pinned(corepath,CORE)
    sc=code_ranges(socpath,soc,BASE,RANGES);check_llvm(sc,soc,llvm,BASE)
    cc=code_ranges(corepath,core,CORE_BASE,CORE_RANGES);check_llvm(cc,core,llvm,CORE_BASE)
    code={**sc,**cc};state=state_fixture();visited=set();digest=hashlib.sha256()
    routes={'existing':0,'created':0,'failure':0};diag=0
    with tempfile.TemporaryDirectory(prefix='heap-get-') as tmp:
        fns=[]
        for opt in ('-O0','-O2'):
            path=Path(tmp)/('get'+opt+'.so')
            subprocess.run(['gcc',opt,'-std=c11','-Wall','-Wextra','-Werror','-Wconversion','-pedantic','-fsanitize=undefined','-fno-sanitize-recover=undefined','-shared','-fPIC','-I',str(ROOT/'include'),*[str(ROOT/'models'/s) for s in ('amd_soc_heap_get.c','amd_soc_heap.c','pei_core_hob.c','pei_core_guid.c','apob_hob_build.c')],'-o',str(path)],check=True)
            f=c.CDLL(str(path)).amd_soc_heap_get_or_allocate_model
            f.argtypes=[c.POINTER(Arena),c.c_uint32,c.c_uint32,c.c_uint16,c.POINTER(c.c_uint32),c.POINTER(Result)]
            f.restype=c.c_bool;fns.append(f)
        cases=[]
        for rows,handle,size,mode in product(layouts(),(0,1,2,0xffffffff),(0,1,7,8,33,64,4096),('empty','short','exact','extra')):
            aligned=(size+47)&~7
            space={'empty':0,'short':aligned-1,'exact':aligned,'extra':aligned+48}[mode]
            cases.append((rows,handle,size,space,0x6000))
        for size,space in product((0xffcf,0xffd0,0xffd1,0xffd7),(0,0xfff8)):
            cases.append(((),1,size,space,LARGE_CAPACITY))
        for size in (0xffd8,0x10000,0xffffffff):
            cases.append(((heap_hob(1,4),),1,size,0,0x1000))
        def check(rows,handle,size,space,capacity,index):
            arena=make_arena(rows,space,capacity)
            cpu=CPU(code,soc,core,state,arena,(0,1,0xffffffff,0x12345678)[index%4])
            tail=(0xca51+index*31)&0xffff;expected=cpu.get(handle,size,tail)
            out=cpu.arena_bytes()
            tail=cpu.header_tail
            need(cpu.state_bytes()==state,'private state differs')
            output_bytes=cpu.request_bytes(4)
            need(output_bytes[:8]==bytes((i*31+3)%256 for i in range(8)) and
                 output_bytes[-8:]==bytes((i*31+3)%256 for i in range(12,20)),'output canaries changed')
            visited.update(cpu.visited)
            routes['existing' if not expected[1] else 'created' if expected[2] else 'failure']+=1
            for f in fns:
                ab,a=model_arena(arena,ARENA);p=c.c_uint32(INITIAL_OUTPUT);r=Result()
                need(f(c.byref(a),handle,size,tail,c.byref(p),c.byref(r)) and
                     (r.snapshot(p.value),bytes(ab))==(expected,out),'wrapper differs '+repr((handle,size,r.snapshot(p.value),expected)))
            digest.update(repr((handle,size,space,tail,expected,hashlib.sha256(out).hexdigest())).encode())
            return expected,out
        for i,case in enumerate(cases):
            expected,_=check(*case,i)
            diag+=bool(expected[4])
        sequences=0
        for handle,size,second in product((1,2,0xffffffff),(0,1,7,64),(0,4096,0xffffffff)):
            arena=make_arena((),(size+47)&~7,0x1000)
            cpu=CPU(code,soc,core,state,arena,0)
            first=cpu.get(handle,size,0x1234);new=cpu.arena_bytes();first_tail=cpu.header_tail;visited.update(cpu.visited)
            need(first[2] and first[1],'first composed allocation failed')
            cpu=CPU(code,soc,core,state,new,0)
            later=cpu.get(handle,second,0x4321);later_tail=cpu.header_tail;visited.update(cpu.visited)
            need(later[2] and not later[1] and later[-1]==first[-1] and cpu.arena_bytes()==new,'existing reuse differs')
            for f in fns:
                ab,a=model_arena(arena,ARENA);p=c.c_uint32(INITIAL_OUTPUT);r=Result()
                need(f(c.byref(a),handle,size,first_tail,c.byref(p),c.byref(r)) and
                     (r.snapshot(p.value),bytes(ab))==(first,new),'composed allocation differs')
                p.value=INITIAL_OUTPUT
                need(f(c.byref(a),handle,second,later_tail,c.byref(p),c.byref(r)) and
                     (r.snapshot(p.value),bytes(ab))==(later,new),'composed reuse differs')
            sequences+=1
            digest.update(repr((handle,size,second,first,later,hashlib.sha256(new).hexdigest())).encode())
    new_starts={pc for pc in sc if ENTRY<=pc<0x09bd4beb}
    need(new_starts<=visited,'unvisited get-or-allocate instructions')
    return {'image_sha256':SOC,'core_image_sha256':CORE,'ranges':RANGES,'core_ranges':CORE_RANGES,
        'builds':['-O0','-O2'],'cases_per_build':len(cases),'reuse_sequences_per_build':sequences,
        'routes':routes,'diagnostic_requests_per_build':diag,'new_instruction_starts':len(new_starts),
        'new_instruction_starts_visited':len(new_starts&visited),'soc_instruction_starts':len(sc),
        'core_instruction_starts':len(cc),'instruction_starts':len(code),'visited_instruction_starts':len(visited),
        'unvisited_soc_rvas':sorted(x-BASE for x in set(sc)-visited),
        'unvisited_core_rvas':sorted(x-CORE_BASE for x in set(cc)-visited),
        'fixture_projection_sha256':digest.hexdigest(),
        'scope':'Complete ordinary get-or-allocate caller composed with native SoC heap and PeiCore services; guarded synthetic state, diagnostic invocation only, no target I/O.'}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('inventory',type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'));a=p.parse_args()
    print(json.dumps(compare(a.inventory,a.llvm_library),indent=2))
if __name__=='__main__':main()
