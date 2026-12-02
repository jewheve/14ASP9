#!/usr/bin/env python3
"""Compare native FreePages, top reclamation, and allocate/free cycles."""
import argparse
import ctypes as c
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from verify_pei_core_pages import (PagesCPU, PagesResult, models as page_models,
    FUNCTIONS as PAGE_FUNCTIONS, state_fixture, INITIAL_OUTPUT, free_layouts)
from verify_pei_core_allocation import (SplitResult, allocation_hob, arena_fixture,
    hob, MASK)
from verify_pei_core_memory import (STATE, STATE_BYTES, GUARD, ARENA, allocate_state)
from verify_pei_core_hob import CORE, BASE, Arena, model_arena
from verify_pei_core_phit import RANGES as INIT_RANGES
from verify_spd_cache_read import ROOT, code_ranges, need
from verify_pmf7 import pinned
from verify_apob_memory_map import check_llvm

RECLAIM, FREE = 0x09b036af,0x09b0372c
FUNCTIONS={RECLAIM-BASE:FREE-BASE,FREE-BASE:0x09b03831-BASE,**PAGE_FUNCTIONS}
RANGES=tuple(FUNCTIONS.items())


class FreeResult(c.Structure):
    _fields_=[('status',c.c_uint32),('selected_record',c.c_uint32),
              ('reclaimed_records',c.c_size_t),('split',SplitResult)]

    def snapshot(self):
        return (self.status,self.selected_record,self.reclaimed_records,self.split.snapshot())


class FreeCPU(PagesCPU):
    def __init__(self,code,image,state,arena):
        super().__init__(code,image,state,arena)
        self.reclaimed=0
        self.selected=0

    def step(self):
        if self.pc==0x09b036f3:
            self.reclaimed+=1
        if self.pc==0x09b03804:
            self.selected=self.r['esi']
        super().step()

    def call(self,target):
        if target==RECLAIM:
            self.push(self.pc)
            self.pc=target
        else:
            super().call(target)

    def reclaim(self,address):
        self.run_allocation(RECLAIM,(),{'ecx':STATE,'edx':address})
        return self.reclaimed

    def free(self,base,pages):
        self.selected=self.reclaimed=0
        self.record_events=[]
        status=self.run_allocation(FREE,(STATE+4,base&0xffffffff,base>>32,pages),{})
        return status,self.selected,self.reclaimed,tuple(self.record_events)


def rows(spec):
    return tuple(allocation_hob(b,l,t,i+2) for i,(b,l,t) in enumerate(spec))


def layouts():
    return (
        rows(((0x200000,0x3000,4),)),
        rows(((0x200000,0x3000,7),)),
        rows(((0x200000,0x3000,4),(0x203000,0x1000,7),(0x204000,0x1000,7))),
        rows(((0x204000,0x1000,7),(0x203000,0x1000,7),(0x200000,0x3000,4))),
        rows(((0x200000,0x3000,4),(0x203000,0,7),(0x203000,0x1000,7))),
        rows(((0x200000,0x3000,4),(0x203000,0x1000,5),(0x204000,0x1000,7))),
        rows(((0x200000,0x1000,4),(0x200000,0x4000,10))),
        rows(((0xfffff000,0x3000,9),(0x100002000,0x1000,7))),
        rows(((0x100000000,0x100003000,1),)),
        rows(((MASK-0x2fff,0x1000,4),(MASK-0x1fff,0x2000,7),(0,0x1000,7))),
        (hob(4,48,0,5),hob(0xfffe,48,0,6),*rows(((0x200000,0x4000,6),))),
        (),
    )


def set_top(arena,top):
    a=bytearray(arena)
    struct.pack_into('<Q',a,GUARD+32,top)
    return bytes(a)


def free_models(lib):
    reclaim=lib.pei_core_reclaim_top_model
    reclaim.argtypes=[c.POINTER(c.c_uint8),c.c_size_t,c.POINTER(Arena),
                      c.c_uint32,c.POINTER(c.c_size_t)]
    reclaim.restype=c.c_bool
    free=lib.pei_core_free_pages_model
    free.argtypes=[c.POINTER(c.c_uint8),c.c_size_t,c.POINTER(Arena),c.c_uint64,
                   c.c_uint32,c.POINTER(FreeResult)]
    free.restype=c.c_bool
    return reclaim,free


def compare(inventory,llvm):
    path=inventory/'local-only/pe'/f'{CORE}.efi'
    image=pinned(path,CORE)
    need(image[0x5650:0x5658]==b'PEI SERV' and struct.unpack_from('<I',image,0x5650+0x84)[0]==FREE,
         'wrong FreePages table slot')
    code=code_ranges(path,image,BASE,RANGES)
    check_llvm(code,image,llvm,BASE)
    init=code_ranges(path,image,BASE,INIT_RANGES)
    visited=set()
    digest=hashlib.sha256()
    reclaim_cases=[]
    free_cases=[]
    cycles=[]
    failed_allocations=[]
    statuses={}
    count_reclaimed=0
    route_counts={'failed':0,'reused':0,'created':0}

    def save(cpu,proj):
        visited.update(cpu.visited)
        result=(proj,cpu.state_bytes(),cpu.arena_bytes())
        digest.update(repr((proj,hashlib.sha256(result[1]+result[2]).hexdigest())).encode())
        return result

    for layout in layouts()[:-1]:
        for i,row in enumerate(layout):
            if struct.unpack_from('<H',row)[0]!=2:
                continue
            base=struct.unpack_from('<Q',row,24)[0]
            address=ARENA+56+sum(map(len,layout[:i]))
            for top,mode in product((base,(base+0x1000)&MASK,(base+0x100000000)&MASK),
                                    ((0,0),(1,0),(1,1),(0,1))):
                state=state_fixture(mode,private_top=top)
                arena=set_top(arena_fixture(init,image,layout,0),top)
                cpu=FreeCPU(code,image,state,arena)
                reclaim_cases.append((state,arena,address,save(cpu,cpu.reclaim(address))))

    # Use registered private top for realistic HOB space separate from page addresses.
    for layout,free_space,mode in product(layouts(),(0,48,96),((1,0),(0,0))):
        addresses=(0x200000,0x201000,0x202000,0x203000,0x100000000,
                   0x200001,MASK-0xfff)
        for address,pages in product(addresses,(0,1,2,3,0x100000,0xffffffff)):
            arena=arena_fixture(init,image,layout,free_space)
            state=state_fixture(mode,private_top=address)
            cpu=FreeCPU(code,image,state,arena)
            proj=cpu.free(address,pages)
            free_cases.append((state,arena,address,pages,save(cpu,proj)))
            statuses[hex(proj[0])]=statuses.get(hex(proj[0]),0)+1
            count_reclaimed+=proj[2]
            for route,_,_ in proj[3]:
                route_counts[('failed','reused','created')[route]]+=1
    for address,pages,missing in product((0,0x200000,0x200001,MASK-0xfff),
                                         (0,1,2,0xffffffff),(True,False)):
        arena=arena_fixture(init,image,(),96)
        state=state_fixture(missing=missing)
        cpu=FreeCPU(code,image,state,arena)
        proj=cpu.free(address,pages)
        free_cases.append((state,arena,address,pages,save(cpu,proj)))
        statuses[hex(proj[0])]=statuses.get(hex(proj[0]),0)+1
    # Compose two original service paths on the same guarded private state/HOBs.
    for layout,space,mode,pages in product((*free_layouts(),layouts()[10]),
                       (0,48,96,0x3000),((1,0),(0,0)),(1,2,3,4)):
        state=state_fixture(mode,private_base=0x200000,private_top=0x206000)
        arena=arena_fixture(init,image,layout,space)
        cpu=FreeCPU(code,image,state,arena)
        ap=cpu.allocate(4,pages)
        before=save(cpu,ap)
        if ap[0]==0:
            fp=cpu.free(ap[-1],pages)
            after=save(cpu,fp)
            cycles.append((state,arena,pages,before,after))
        else:
            failed_allocations.append((state,arena,pages,before))
    with tempfile.TemporaryDirectory(prefix='pei-free-') as tmp:
        for opt in ('-O0','-O2'):
            libpath=Path(tmp)/('free'+opt+'.so')
            subprocess.run(['gcc',opt,'-std=c11','-Wall','-Wextra','-Werror','-Wconversion',
                '-pedantic','-fsanitize=undefined','-fno-sanitize-recover=undefined',
                '-fPIC','-shared','-I',str(ROOT/'include'),*[str(ROOT/'models'/s) for s in
                    ('pei_core_free.c','pei_core_pages.c','pei_core_allocation.c','pei_core_hob.c')],
                '-o',str(libpath)],check=True)
            lib=c.CDLL(str(libpath))
            reclaim,free=free_models(lib)
            _,_,allocate=page_models(lib)
            for state,arena,address,expected in reclaim_cases:
                sb,sp=allocate_state(state)
                ab,a=model_arena(arena,ARENA)
                result=c.c_size_t()
                need(reclaim(sp,STATE_BYTES,c.byref(a),address,c.byref(result)) and
                     (result.value,bytes(sb),bytes(ab))==expected,'reclaim differs')
            for state,arena,address,pages,expected in free_cases:
                sb,sp=allocate_state(state)
                ab,a=model_arena(arena,ARENA)
                result=FreeResult()
                need(free(sp,STATE_BYTES,c.byref(a),address,pages,c.byref(result)) and
                     (result.snapshot(),bytes(sb),bytes(ab))==expected,
                     'free differs: '+repr((address,pages,result.snapshot(),expected[0])))
            for state,arena,pages,before,after in cycles:
                sb,sp=allocate_state(state)
                ab,a=model_arena(arena,ARENA)
                addr=c.c_uint64(INITIAL_OUTPUT)
                ap=PagesResult()
                fp=FreeResult()
                need(allocate(sp,STATE_BYTES,c.byref(a),4,pages,c.byref(addr),c.byref(ap)) and
                     (ap.snapshot(addr.value),bytes(sb),bytes(ab))==before,'cycle allocation differs')
                need(free(sp,STATE_BYTES,c.byref(a),addr.value,pages,c.byref(fp)) and
                     (fp.snapshot(),bytes(sb),bytes(ab))==after,'cycle free differs')
            for state,arena,pages,before in failed_allocations:
                sb,sp=allocate_state(state)
                ab,a=model_arena(arena,ARENA)
                addr=c.c_uint64(INITIAL_OUTPUT)
                ap=PagesResult()
                need(allocate(sp,STATE_BYTES,c.byref(a),4,pages,c.byref(addr),c.byref(ap)) and
                     (ap.snapshot(addr.value),bytes(sb),bytes(ab))==before,'failed cycle allocation differs')
            state=state_fixture()
            arena=arena_fixture(init,image,layouts()[0],96)
            sb,sp=allocate_state(state)
            ab,a=model_arena(arena,ARENA)
            n=c.c_size_t()
            need(not reclaim(sp,STATE_BYTES,c.byref(a),ARENA+57,c.byref(n)) and
                 bytes(sb)==state and bytes(ab)==arena,'invalid target host guard')
    new_starts={pc for pc in code if RECLAIM<=pc<0x09b03831}
    need(new_starts<=visited,'unvisited FreePages or reclaim instructions')
    return {'image_sha256':CORE,'ranges':RANGES,'service_table_slot':'0x84',
            'builds':['-O0','-O2'],'reclaim_cases_per_build':len(reclaim_cases),
            'free_cases_per_build':len(free_cases),'allocate_free_cycles_per_build':len(cycles),
            'failed_cycle_allocations_per_build':len(failed_allocations),'host_bounds_cases_per_build':1,
            'new_instruction_starts':len(new_starts),'new_instruction_starts_visited':len(new_starts&visited),'free_status_counts_per_build':statuses,
            'free_reclaimed_records_per_build':count_reclaimed,'free_split_routes_per_build':route_counts,
            'instruction_starts':len(code),'visited_instruction_starts':len(visited),
            'unvisited_rvas':sorted(pc-BASE for pc in set(code)-visited),
            'fixture_projection_sha256':digest.hexdigest(),
            'scope':'Complete ordinary FreePages, range splitting and top reclamation; composed AllocatePages/FreePages sequences on synthetic guarded state and HOB descriptions, no physical memory access.'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory',type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'))
    a=p.parse_args()
    print(json.dumps(compare(a.inventory,a.llvm_library),indent=2))

if __name__=='__main__':main()
