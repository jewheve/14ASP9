#!/usr/bin/env python3
"""Compare aligned allocation and original page-service composition."""
import argparse
import ctypes as c
import hashlib,json,struct,subprocess,tempfile
from itertools import product
from pathlib import Path
from verify_pei_core_pool import PoolCPU, ALLOC_WRAP, FREE_WRAP
from verify_pei_core_free import FUNCTIONS as FREE_FUNCTIONS
from verify_pei_core_pages import state_fixture, free_layouts
from verify_pei_core_allocation import arena_fixture
from verify_pei_core_memory import STATE_BYTES,GUARD,ARENA,allocate_state
from verify_pei_core_hob import CORE,BASE,Arena,model_arena
from verify_pei_core_phit import RANGES as INIT_RANGES
from verify_spd_cache_read import ROOT,code_ranges,need
from verify_pmf7 import pinned
from verify_apob_memory_map import check_llvm
ENTRY=0x09b05055
FUNCTIONS={ENTRY-BASE:0x09b05119-BASE,ALLOC_WRAP-BASE:FREE_WRAP-BASE,
           FREE_WRAP-BASE:0x09b0542d-BASE,**FREE_FUNCTIONS}
RANGES=tuple(FUNCTIONS.items())

class Release(c.Structure):
    _fields_=[('base',c.c_uint64),('pages',c.c_uint32),('status',c.c_uint32)]
class Result(c.Structure):
    _fields_=[('address',c.c_uint32),('requested_pages',c.c_uint32),
              ('allocate_status',c.c_uint32),('release_count',c.c_uint32),
              ('allocation_attempted',c.c_bool),('releases',Release*2)]
    def snapshot(self):
        return self.address,self.allocation_attempted,self.requested_pages,self.allocate_status,tuple((x.base,x.pages,x.status) for x in self.releases[:self.release_count])

class CPU(PoolCPU):
    def __init__(self,code,image,state,arena):
        super().__init__(code,image,state,arena)
        self.allocation=None
        self.releases=[]
        self.pending_wrapper=None
    def step(self):
        if self.pending_wrapper and self.pc==self.pending_wrapper[0]:
            _,kind,args=self.pending_wrapper
            if kind==ALLOC_WRAP:
                self.allocation=(*args,self.r['eax'])
            else:
                self.releases.append((*args,self.r['eax']))
            self.pending_wrapper=None
        end,op,args=self.code[self.pc]
        if op=='not':
            self.visited.add(self.pc)
            self.write(args[0],~self.read(args[0]))
            self.pc=end
        else:
            super().step()
    def call(self,target):
        if target in (ALLOC_WRAP,FREE_WRAP):
            need(self.pending_wrapper is None,'nested wrapper')
            sp=self.r['esp']
            args=(self.r['edx'],) if target==ALLOC_WRAP else (self.load(sp,4)|(self.load(sp+4,4)<<32),self.r['ecx'])
            self.pending_wrapper=(self.pc,target,args)
            self.push(self.pc)
            self.pc=target
        else:
            super().call(target)
    def run(self,pages,align):
        address=self.run_allocation(ENTRY,(align,),{'edx':pages,'ecx':0x12345678})
        need(self.pending_wrapper is None,'unfinished wrapper')
        return address,self.allocation is not None,*(self.allocation or (0,0)),tuple(self.releases)

def compare(inv,llvm):
    path=inv/'local-only/pe'/f'{CORE}.efi';image=pinned(path,CORE)
    code=code_ranges(path,image,BASE,RANGES);check_llvm(code,image,llvm,BASE)
    init=code_ranges(path,image,BASE,INIT_RANGES)
    visited=set();digest=hashlib.sha256();count=0;routes={};release_counts={}
    with tempfile.TemporaryDirectory(prefix='pei-aligned-') as tmp:
        models=[]
        for opt in ('-O0','-O2'):
            lib=Path(tmp)/('aligned'+opt+'.so')
            subprocess.run(['gcc',opt,'-std=c11','-Wall','-Wextra','-Werror','-Wconversion','-pedantic','-fsanitize=undefined','-fno-sanitize-recover=undefined','-shared','-fPIC','-I',str(ROOT/'include'),*[str(ROOT/'models'/f'pei_core_{x}.c') for x in ('aligned','pool','free','pages','allocation','hob')],'-o',str(lib)],check=True)
            f=c.CDLL(str(lib)).pei_core_aligned_pages_model;f.argtypes=[c.POINTER(c.c_uint8),c.c_size_t,c.POINTER(Arena),c.c_uint32,c.c_uint32,c.POINTER(Result)];f.restype=c.c_bool;models.append(f)
        cases=[]
        for rows,space,mode,pages,align in product((free_layouts()[0],free_layouts()[3],free_layouts()[11],free_layouts()[12]),(0,48,0x4000),((0,0),(1,0)),(0,1,2,4,0xffffffff),(0,4096,4097,8192,0x3000,0x10000,0xffffffff)):
            cases.append((rows,space,state_fixture(mode,private_base=0x200000,private_top=0x220000),pages,align))
        for top,pages,align in product((0x100020000,0x220123,0x221000),(1,2,8),(8192,0x10000,0x20000)):
            cases.append((free_layouts()[11],96,state_fixture((1,0),private_base=top-0x20000,private_top=top),pages,align))
        for rows,space,state,pages,align in cases:
            arena=arena_fixture(init,image,rows,space)
            cpu=CPU(code,image,state,arena);proj=cpu.run(pages,align);expected=(proj,cpu.state_bytes(),cpu.arena_bytes())
            visited.update(cpu.visited);count+=1
            k=str(proj[1])+':'+hex(proj[3]);routes[k]=routes.get(k,0)+1
            k=str(len(proj[4]));release_counts[k]=release_counts.get(k,0)+1
            digest.update(repr((pages,align,proj,hashlib.sha256(expected[1]+expected[2]).hexdigest())).encode())
            for f in models:
                sb,sp=allocate_state(state);ab,a=model_arena(arena,ARENA);r=Result()
                need(f(sp,STATE_BYTES,c.byref(a),pages,align,c.byref(r)),'host fixture rejected')
                need((r.snapshot(),bytes(sb),bytes(ab))==expected,'aligned allocation differs '+repr((pages,align,r.snapshot(),proj)))
    new={pc for pc in code if ENTRY<=pc<0x09b05119}
    need(new<=visited,'unvisited aligned caller instructions')
    return {'image_sha256':CORE,'ranges':RANGES,'builds':['-O0','-O2'],'cases_per_build':count,'allocation_routes':routes,'release_counts':release_counts,'new_instruction_starts':len(new),'new_instruction_starts_visited':len(new&visited),'instruction_starts':len(code),'visited_instruction_starts':len(visited),'unvisited_rvas':sorted(x-BASE for x in set(code)-visited),'fixture_projection_sha256':digest.hexdigest(),'scope':'Complete aligned-page caller composed with original ordinary allocation/release services, synthetic guarded state and HOB descriptions only.'}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('inventory',type=Path);p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'));a=p.parse_args();print(json.dumps(compare(a.inventory,a.llvm_library),indent=2))
if __name__=='__main__':main()
