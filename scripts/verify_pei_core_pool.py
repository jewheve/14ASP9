#!/usr/bin/env python3
"""Differentially test native pool service and PEI memory runtime wrappers."""
import argparse
import ctypes as c
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from verify_pei_core_free import FreeCPU, FreeResult, FREE, FUNCTIONS as FREE_FUNCTIONS
from verify_pei_core_pages import (ALLOCATE, PagesResult, state_fixture, free_layouts,
                                   INITIAL_OUTPUT, OUT)
from verify_pei_core_allocation import arena_fixture, MASK
from verify_pei_core_relocation import SERVICES
from verify_pei_core_memory import STATE, STATE_BYTES, GUARD, ARENA, allocate_state
from verify_pei_core_hob import CORE, BASE, CREATE, Arena, initial, model_arena
from verify_pei_core_phit import RANGES as INIT_RANGES
from verify_spd_cache_read import ROOT, code_ranges, need
from verify_pmf7 import pinned
from verify_apob_memory_map import check_llvm

POOL, RAW, ZERO_POOL, ZERO_BUFFER, ALLOC_WRAP, FREE_WRAP = (
    0x09b03831,0x09b05119,0x09b0514e,0x09b05528,0x09b053d6,0x09b05400)
FUNCTIONS={POOL-BASE:0x09b03889-BASE, RAW-BASE:ZERO_POOL-BASE,
           ZERO_POOL-BASE:0x09b05166-BASE,ZERO_BUFFER-BASE:0x09b05539-BASE,
           ALLOC_WRAP-BASE:FREE_WRAP-BASE,FREE_WRAP-BASE:0x09b0542d-BASE,**FREE_FUNCTIONS}
RANGES=tuple(FUNCTIONS.items())
POOL_CAPACITY=0x11000
INITIAL_PTR=0xa5a5a5a5


class PoolResult(c.Structure):
    _fields_=[('status',c.c_uint32),('output_written',c.c_bool)]


class PoolCPU(FreeCPU):
    def __init__(self,code,image,state,arena):
        super().__init__(code,image,state,arena)
        self.arena_size=len(arena)
        self.store(SERVICES+0x4c,POOL,4)
        self.store(SERVICES+0x48,ALLOCATE,4)
        self.store(SERVICES+0x84,FREE,4)
        self.pool_output_written=False

    def arena_bytes(self):
        return bytes(self.mem[ARENA-GUARD:ARENA-GUARD+self.arena_size])

    def step(self):
        if self.pc==0x09b03882:
            self.pool_output_written=True
        end,op,args=self.code[self.pc]
        if op=='rep' and args[0].startswith('stos '):
            self.visited.add(self.pc)
            size=4 if 'dword' in args[0] else 1
            count=self.r['ecx']
            address=self.r['edi']
            length=count*size
            need(not self.df and length<=0xfff0 and
                 ARENA<=address<=ARENA+self.arena_size-2*GUARD-length,
                 'zero outside bounded pool arena')
            pattern=(self.r['eax']&((1<<(8*size))-1)).to_bytes(size,'little')
            self.mem[address:address+length]=pattern*count
            self.r['edi']+=length
            self.r['ecx']=0
            self.pc=end
        else:
            super().step()

    def call(self,target):
        if target==CREATE and self.pc==0x09b0386c:
            stack=self.r['esp']
            need(self.load(stack,4)==STATE+4 and self.load(stack+4,4)==7 and
                 8<=self.load(stack+8,4)<=0xfff8,'wrong original pool HOB call')
            self.push(self.pc)
            self.pc=target
        elif target in (POOL,RAW,ZERO_POOL,ALLOCATE,FREE):
            self.push(self.pc)
            self.pc=target
        else:
            super().call(target)

    def pool(self,size,kind):
        self.store(OUT,INITIAL_PTR,4)
        if kind=='service':
            status=self.run_allocation(POOL,(STATE+4,size,OUT),{})
            return status,self.pool_output_written,self.load(OUT,4)
        entry={'raw':RAW,'zero':ZERO_POOL}[kind]
        return self.run_allocation(entry,(),{'ecx':size})

    def wrapped_allocate(self,typ,pages):
        status=self.run_allocation(ALLOC_WRAP,(OUT,),{'ecx':typ,'edx':pages})
        return self.project(status)

    def wrapped_free(self,base,pages):
        status=self.run_allocation(FREE_WRAP,(base&0xffffffff,base>>32),{'ecx':pages})
        return status,self.selected,self.reclaimed,tuple(self.record_events)


def models(lib):
    service=lib.pei_core_allocate_pool_model
    service.argtypes=[c.POINTER(Arena),c.c_uint32,c.POINTER(c.c_uint32),c.POINTER(PoolResult)]
    service.restype=c.c_bool
    raw=lib.pei_core_pool_pointer_model
    zero=lib.pei_core_zero_pool_model
    for f in (raw,zero):
        f.argtypes=[c.POINTER(Arena),c.c_uint32,c.POINTER(c.c_uint32)]
        f.restype=c.c_bool
    allocate=lib.pei_core_allocate_pages_wrapper_model
    allocate.argtypes=[c.POINTER(c.c_uint8),c.c_size_t,c.POINTER(Arena),c.c_uint32,
        c.c_uint32,c.POINTER(c.c_uint64),c.POINTER(PagesResult)]
    allocate.restype=c.c_bool
    free=lib.pei_core_free_pages_wrapper_model
    free.argtypes=[c.POINTER(c.c_uint8),c.c_size_t,c.POINTER(Arena),c.c_uint64,
        c.c_uint32,c.POINTER(FreeResult)]
    free.restype=c.c_bool
    return service,raw,zero,allocate,free


def compare(inventory,llvm,source_root):
    path=inventory/'local-only/pe'/f'{CORE}.efi'
    image=pinned(path,CORE)
    need(image[0x5650:0x5658]==b'PEI SERV' and
         all(struct.unpack_from('<I',image,0x5650+slot)[0]==entry
             for slot,entry in ((0x34,CREATE),(0x48,ALLOCATE),(0x4c,POOL),(0x84,FREE))),
         'wrong service slots')
    code=code_ranges(path,image,BASE,RANGES)
    check_llvm(code,image,llvm,BASE)
    init=code_ranges(path,image,BASE,INIT_RANGES)
    counts={'service':0,'raw':0,'zero':0,'allocate_wrapper':0,'free_wrapper':0}
    pool_statuses={}
    pool_output_routes={'success_pointer':0,'error_null_output':0,'error_untouched_output':0}
    visited=set()
    digest=hashlib.sha256()
    with tempfile.TemporaryDirectory(prefix='pei-pool-') as tmp:
        compiled=[]
        for opt in ('-O0','-O2'):
            libpath=Path(tmp)/('pool'+opt+'.so')
            subprocess.run(['gcc',opt,'-std=c11','-Wall','-Wextra','-Werror','-Wconversion',
                '-pedantic','-fsanitize=undefined','-fno-sanitize-recover=undefined',
                '-fPIC','-shared','-I',str(source_root/'include'),'-I',str(ROOT/'include'),
                str(source_root/'models/pei_core_pool.c'),*[str(ROOT/'models'/s) for s in
                    ('pei_core_free.c','pei_core_pages.c','pei_core_allocation.c','pei_core_hob.c')],
                '-o',str(libpath)],check=True)
            compiled.append(models(c.CDLL(str(libpath))))
        sizes=(0,1,2,3,4,5,7,8,9,15,16,47,48,0x1000,0xffe8,0xffef,0xfff0,
               0xfff1,0xfff8,0x10000,0xffffffff)
        for space,existing in product((0,7,8,15,16,23,24,47,48,96,0xfff0,0xfff8,0x10000),(False,True)):
            arena=initial(ARENA,POOL_CAPACITY,space,existing)
            state=state_fixture()
            for size,kind in product(sizes,('service','raw','zero')):
                cpu=PoolCPU(code,image,state,arena)
                expected=cpu.pool(size,kind)
                out=cpu.arena_bytes()
                need(cpu.state_bytes()==state,'pool state differs')
                visited.update(cpu.visited)
                counts[kind]+=1
                if kind=='service':
                    key=hex(expected[0])
                    pool_statuses[key]=pool_statuses.get(key,0)+1
                    status,written,pointer=expected
                    if not status:
                        need(written and pointer!=0,'successful pool did not return pointer')
                        pool_output_routes['success_pointer']+=1
                    elif written:
                        need(pointer==0,'pool error output was not null')
                        pool_output_routes['error_null_output']+=1
                    else:
                        need(pointer==INITIAL_PTR,'oversized pool changed output')
                        pool_output_routes['error_untouched_output']+=1
                digest.update(repr((space,existing,size,kind,expected,hashlib.sha256(out).hexdigest())).encode())
                for service,raw,zero,_,_ in compiled:
                    ab,a=model_arena(arena,ARENA)
                    pointer=c.c_uint32(INITIAL_PTR)
                    if kind=='service':
                        result=PoolResult()
                        need(service(c.byref(a),size,c.byref(pointer),c.byref(result)),
                             'valid pool fixture rejected')
                        actual=(result.status,result.output_written,pointer.value)
                    else:
                        need((raw if kind=='raw' else zero)(c.byref(a),size,c.byref(pointer)),
                             'valid wrapper fixture rejected')
                        actual=pointer.value
                    need(actual==expected and bytes(ab)==out,'pool projection differs: '+repr((kind,size,space,actual,expected)))
        for rows,space,mode,typ,pages,missing in product((free_layouts()[0],free_layouts()[3],free_layouts()[5],free_layouts()[11],free_layouts()[12]),
                         (0,48,0x3000),((0,0),(1,0)),(0,4,7,9,10),(0,1,2,0x100000),(False,True)):
            state=state_fixture(mode,missing=missing)
            arena=arena_fixture(init,image,rows,space)
            cpu=PoolCPU(code,image,state,arena)
            expected=cpu.wrapped_allocate(typ,pages)
            result=(expected,cpu.state_bytes(),cpu.arena_bytes())
            counts['allocate_wrapper']+=1
            visited.update(cpu.visited)
            digest.update(repr((space,mode,typ,pages,missing,expected,hashlib.sha256(result[1]+result[2]).hexdigest())).encode())
            for _,_,_,allocate,_ in compiled:
                sb,sp=allocate_state(state)
                ab,a=model_arena(arena,ARENA)
                pointer=c.c_uint64(INITIAL_OUTPUT)
                r=PagesResult()
                need(allocate(sp,STATE_BYTES,c.byref(a),typ,pages,c.byref(pointer),c.byref(r)) and
                     (r.snapshot(pointer.value),bytes(sb),bytes(ab))==result,'allocate wrapper differs')
        # Direct FreePages wrapper uses the actual stack ordering and ECX page count.
        from verify_pei_core_free import layouts
        for rows,space,mode,base,pages,missing in product((layouts()[0],layouts()[2],layouts()[3],layouts()[7],layouts()[10],()),
                         (0,48,96),((0,0),(1,0)),(0x200000,0x201000,0x200001,0x100000000,MASK-0xfff),(0,1,2,0x100000),(False,True)):
            state=state_fixture(mode,private_top=base,missing=missing)
            arena=arena_fixture(init,image,rows,space)
            cpu=PoolCPU(code,image,state,arena)
            expected=cpu.wrapped_free(base,pages)
            result=(expected,cpu.state_bytes(),cpu.arena_bytes())
            counts['free_wrapper']+=1
            visited.update(cpu.visited)
            digest.update(repr((space,mode,base,pages,missing,expected,hashlib.sha256(result[1]+result[2]).hexdigest())).encode())
            for _,_,_,_,free in compiled:
                sb,sp=allocate_state(state)
                ab,a=model_arena(arena,ARENA)
                r=FreeResult()
                need(free(sp,STATE_BYTES,c.byref(a),base,pages,c.byref(r)) and
                     (r.snapshot(),bytes(sb),bytes(ab))==result,'free wrapper differs')
        # Host-only guard: valid size cannot create a HOB past the bounded byte array.
        for service,raw,zero,_,_ in compiled:
            malformed=initial(ARENA,POOL_CAPACITY,0x10000)
            ab,a=model_arena(malformed,ARENA)
            a.capacity=64
            pointer=c.c_uint32(INITIAL_PTR)
            r=PoolResult()
            need(not service(c.byref(a),8,c.byref(pointer),c.byref(r)) and
                 pointer.value==INITIAL_PTR and bytes(ab)==malformed,'pool host bound differs')
            need(not raw(c.byref(a),8,c.byref(pointer)) and bytes(ab)==malformed,'raw host bound differs')
            need(not zero(c.byref(a),8,c.byref(pointer)) and bytes(ab)==malformed,'zero host bound differs')
    new_starts={pc for entry in (POOL,RAW,ZERO_POOL,ZERO_BUFFER,ALLOC_WRAP,FREE_WRAP)
        for pc in code if entry<=pc<BASE+FUNCTIONS[entry-BASE]}
    need(new_starts<=visited,'unvisited pool/runtime wrapper instructions')
    need(set(code)-visited=={0x09b0434a,0x09b0434f},'unexpected unvisited dependency instructions')
    return {'image_sha256':CORE,'ranges':RANGES,'service_table_slot':'0x4c',
            'builds':['-O0','-O2'],'cases_per_build':counts,
            'pool_service_status_counts_per_build':pool_statuses,'pool_output_routes_per_build':pool_output_routes,
            'host_bounds_cases_per_build':3,
            'new_instruction_starts':len(new_starts),'new_instruction_starts_visited':len(new_starts&visited),
            'instruction_starts':len(code),'visited_instruction_starts':len(visited),
            'unvisited_rvas':sorted(pc-BASE for pc in set(code)-visited),
            'fixture_projection_sha256':digest.hexdigest(),
            'scope':'Ordinary AllocatePool, raw and zeroed pool helpers, and page allocation/release wrappers through native table-backed services; bounded synthetic arenas and IDT/service table, no physical memory access or firmware execution.'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory',type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'))
    a=p.parse_args()
    print(json.dumps(compare(a.inventory,a.llvm_library,Path(__file__).resolve().parents[1]),indent=2))

if __name__=='__main__':main()
