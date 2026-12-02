#!/usr/bin/env python3
"""Compare native AllocatePages, ordinary fallback and merging on host arenas."""
import argparse
import ctypes as c
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from verify_pei_core_allocation import (AllocationCPU, RecordResult, RANGES as ALLOC_RANGES,
                                        FUNCTIONS as ALLOC_FUNCTIONS, allocation_hob,
                                        arena_fixture, hob, layouts, MASK)
from verify_pei_core_relocation import state_for_install
from verify_pei_core_memory import (STATE, STATE_BYTES, GUARD, ARENA,
                                    allocate_state)
from verify_pei_core_hob import CORE, BASE, Arena, model_arena
from verify_pei_core_phit import RANGES as INIT_RANGES
from verify_spd_cache_read import ROOT, code_ranges, need
from verify_pmf7 import pinned
from verify_apob_memory_map import check_llvm

MERGE, FALLBACK, ALLOCATE = 0x09b0342b,0x09b034fa,0x09b035c5
FUNCTIONS={MERGE-BASE:FALLBACK-BASE,FALLBACK-BASE:ALLOCATE-BASE,
           ALLOCATE-BASE:0x09b036af-BASE,**ALLOC_FUNCTIONS}
RANGES=tuple(FUNCTIONS.items())
OUT=0x3700
INITIAL_OUTPUT=0xa5a5a5a5a5a5a5a5


class PagesResult(c.Structure):
    _fields_=[('status',c.c_uint32),('output_written',c.c_bool),('fallback_used',c.c_bool),
              ('merge_passes',c.c_size_t),('merged_records',c.c_size_t),
              ('record_requests',c.c_size_t),('record',RecordResult*2)]

    def snapshot(self,output):
        return (self.status,self.output_written,self.fallback_used,
                self.merge_passes,self.merged_records,
                tuple(self.record[i].snapshot() for i in range(self.record_requests)),output)


class PagesCPU(AllocationCPU):
    def __init__(self,code,image,state,arena):
        super().__init__(code,image,state,arena)
        self.store(OUT,INITIAL_OUTPUT,8)
        self.merges=0
        self.merge_passes=0
        self.fallback_used=False
        self.output_written=False

    def step(self):
        if self.pc==0x09b034d5:
            self.merges+=1
        if self.pc in (0x09b03699,0x09b035bc):
            self.output_written=True
        end,op,args=self.code[self.pc]
        if op=='shld':
            self.visited.add(self.pc)
            count=self.read(args[2])&31
            need(count==12,'unexpected shift count')
            self.write(args[0],(self.read(args[0])<<count)|(self.read(args[1])>>(32-count)))
            self.pc=end
        else:
            super().step()

    def call(self,target):
        if target in (FALLBACK,MERGE):
            if target==FALLBACK:
                self.fallback_used=True
            else:
                self.merge_passes+=1
            self.push(self.pc)
            self.pc=target
        else:
            super().call(target)

    def project(self,status):
        return (status,self.output_written,self.fallback_used,self.merge_passes,
                self.merges,tuple(self.record_events),self.load(OUT,8))

    def merge(self):
        al=self.run_allocation(MERGE,(),{'ecx':0,'edx':0})&255
        need(al==int(self.merges!=0),'original merge AL differs')
        return self.merges

    def fallback(self,typ,pages):
        self.fallback_used=True
        ret=self.run_allocation(FALLBACK,(typ,OUT),{'ecx':typ,'edx':pages})
        return self.project(ret)

    def allocate(self,typ,pages):
        ret=self.run_allocation(ALLOCATE,(STATE+4,typ,pages,OUT),{'ecx':0,'edx':0})
        return self.project(ret)


def rows_free(ranges):
    return tuple(allocation_hob(b,l,t,i+2) for i,(b,l,t) in enumerate(ranges))


def free_layouts():
    return (
        (),
        rows_free(((0x200000,0x1000,7),)),
        rows_free(((0x200123,0x2100,7),)),
        rows_free(((0x200000,0x1000,7),(0x201000,0x1000,7))),
        rows_free(((0x201000,0x1000,7),(0x200000,0x1000,7))),
        rows_free(((0x201000,0x1000,7),(0x203000,0x1000,7),(0x202000,0x1000,7),(0x200000,0x1000,7))),
        rows_free(((0x200000,0x1000,7),(0x201000,0x1000,10),(0x202000,0x2000,7))),
        rows_free(((0x210001,0,7),(0x200000,0x3000,10))),
        rows_free(((0xfffff000,0x1000,7),(0x100000000,0x2000,7))),
        rows_free(((0x200000,0x1000,7),(0x100001000,0x4000,7))),
        rows_free(((MASK-0xfff,0x1000,7),(0,0x1000,7))),
        (hob(4,48,0,2),*rows_free(((0x200000,0x1000,7),(0x201000,0x1000,7))),hob(0xfffe,24,0,8),hob(0xfffe,48,0,9)),
        rows_free(((0x100000000,0x100003000,7),(0x600000000,0x1000,10))),
    )


def state_fixture(mode=(0,0),private_base=0x200000,private_top=0x202123,missing=False):
    data=state_for_install()
    data[GUARD+0x68],data[GUARD+0x69]=mode
    struct.pack_into('<Q',data,GUARD+0x108,private_base)
    struct.pack_into('<Q',data,GUARD+0x118,private_top)
    if missing:
        struct.pack_into('<I',data,GUARD+0x64,0)
    return bytes(data)


def models(lib):
    merge=lib.pei_core_merge_conventional_model
    merge.argtypes=[c.POINTER(Arena),c.POINTER(c.c_size_t)]
    merge.restype=c.c_bool
    fallback=lib.pei_core_allocate_from_hobs_model
    fallback.argtypes=[c.POINTER(Arena),c.c_uint32,c.c_uint32,c.POINTER(c.c_uint64),c.POINTER(PagesResult)]
    fallback.restype=c.c_bool
    allocate=lib.pei_core_allocate_pages_model
    allocate.argtypes=[c.POINTER(c.c_uint8),c.c_size_t,c.POINTER(Arena),c.c_uint32,c.c_uint32,c.POINTER(c.c_uint64),c.POINTER(PagesResult)]
    allocate.restype=c.c_bool
    return merge,fallback,allocate


def compare(inventory,llvm,source_root):
    path=inventory/'local-only/pe'/f'{CORE}.efi'
    image=pinned(path,CORE)
    need(image[0x5650:0x5658]==b'PEI SERV' and
         struct.unpack_from('<I',image,0x5650+0x48)[0]==ALLOCATE,'wrong AllocatePages slot')
    code=code_ranges(path,image,BASE,RANGES)
    check_llvm(code,image,llvm,BASE)
    init_code=code_ranges(path,image,BASE,INIT_RANGES)
    visited=set()
    digest=hashlib.sha256()
    merged=[]
    fallbacks=[]
    allocations=[]
    state=state_fixture()
    free_rows=free_layouts()
    counts={}
    route_counts={'reused':0,'created':0,'failed':0}

    def count(projected):
        key=hex(projected[0])
        counts[key]=counts.get(key,0)+1
        for route,_,_ in projected[5]:
            route_counts[{0:'failed',1:'reused',2:'created'}[route]]+=1

    for rows in free_rows:
        arena=arena_fixture(init_code,image,rows,96)
        cpu=PagesCPU(code,image,state,arena)
        n=cpu.merge()
        out=cpu.arena_bytes()
        need(cpu.state_bytes()==state,'merge private state differs')
        merged.append((arena,n,out))
        visited.update(cpu.visited)
        digest.update(repr((rows,n,hashlib.sha256(out).hexdigest())).encode())

    for rows,pages,free,typ in product(free_rows,(0,1,2,3,4,0xfffff,0x100000,0x100001,0xffffffff),(0,48,96),(1,10)):
        arena=arena_fixture(init_code,image,rows,free)
        cpu=PagesCPU(code,image,state,arena)
        projected=cpu.fallback(typ,pages)
        out=cpu.arena_bytes()
        need(cpu.state_bytes()==state,'fallback state differs')
        fallbacks.append((arena,typ,pages,projected,out))
        visited.update(cpu.visited)
        digest.update(repr((rows,pages,free,typ,projected,hashlib.sha256(out).hexdigest())).encode())

    # Status/type gates, both state sources, low-word alignment and space
    # outcomes, native record failures, fallback success and merge retries.
    service_cases=[]
    for typ in (*range(12),0xffffffff):
        for missing in (True,False):
            service_cases.append((free_rows[3],0x3000,typ,1,state_fixture(missing=missing)))
    for rows,free,pages,mode in product(
            (free_rows[0],free_rows[2],free_rows[3],free_rows[5],free_rows[11]),
            (0,48,0x1000,0x2100),(0,1,2,4,0xffffffff),((0,0),(1,0),(1,1),(0,1))):
        service_cases.append((rows,free,10,pages,state_fixture(mode)))
    for rows,base,top,pages in product((free_rows[0],free_rows[3]),
            (0xfffff000,0x100000000),(0x100000003,0x100003fff),(0,1,2)):
        service_cases.append((rows,96,4,pages,state_fixture((1,0),base,top)))
    for pages,mode,free in product((0xfffff,0x100000,0x100001),((0,0),(1,0)),(0x1000,0x2100)):
        service_cases.append((free_rows[12],free,1,pages,state_fixture(mode)))
    for rows,free,typ,pages,init in service_cases:
        arena=arena_fixture(init_code,image,rows,free)
        cpu=PagesCPU(code,image,init,arena)
        projected=cpu.allocate(typ,pages)
        result=(projected,cpu.state_bytes(),cpu.arena_bytes())
        allocations.append((arena,init,typ,pages,result))
        visited.update(cpu.visited)
        count(projected)
        digest.update(repr((rows,free,typ,pages,projected,result[1],
                            hashlib.sha256(result[2]).hexdigest())).encode())

    with tempfile.TemporaryDirectory(prefix='pei-pages-') as tmp:
        for opt in ('-O0','-O2'):
            library=Path(tmp)/('pages'+opt+'.so')
            subprocess.run(['gcc',opt,'-std=c11','-Wall','-Wextra','-Werror','-Wconversion',
                            '-pedantic','-fsanitize=undefined','-fno-sanitize-recover=undefined',
                            '-fPIC','-shared','-I',str(source_root/'include'),'-I',str(ROOT/'include'),
                            str(source_root/'models/pei_core_pages.c'),
                            str(ROOT/'models/pei_core_allocation.c'),str(ROOT/'models/pei_core_hob.c'),
                            '-o',str(library)],check=True)
            lib=c.CDLL(str(library))
            merge,fallback,allocate=models(lib)
            for arena,n,expected in merged:
                ab,a=model_arena(arena,ARENA)
                result=c.c_size_t()
                need(merge(c.byref(a),c.byref(result)) and
                     result.value==n and bytes(ab)==expected,'conventional merge differs')
            for arena,typ,pages,projected,expected in fallbacks:
                ab,a=model_arena(arena,ARENA)
                output=c.c_uint64(INITIAL_OUTPUT)
                result=PagesResult()
                need(fallback(c.byref(a),typ,pages,c.byref(output),c.byref(result)) and
                     result.snapshot(output.value)==projected and bytes(ab)==expected,
                     'fallback allocation differs')
            for arena,init,typ,pages,expected in allocations:
                ab,a=model_arena(arena,ARENA)
                sb,sp=allocate_state(init)
                output=c.c_uint64(INITIAL_OUTPUT)
                result=PagesResult()
                need(allocate(sp,STATE_BYTES,c.byref(a),typ,pages,c.byref(output),c.byref(result)),
                     'valid allocation fixture rejected')
                actual=(result.snapshot(output.value),bytes(sb),bytes(ab))
                need(actual==expected,'page service differs: '+repr((typ,pages,actual[0],expected[0])))
            malformed=bytearray(arena_fixture(init_code,image,(hob(4,48),),96))
            struct.pack_into('<H',malformed,GUARD+56+2,0)
            ab,a=model_arena(bytes(malformed),ARENA)
            result=c.c_size_t()
            need(not merge(c.byref(a),c.byref(result)) and bytes(ab)==malformed,
                 'malformed host guard differs')
            sb,sp=allocate_state(state)
            output=c.c_uint64(INITIAL_OUTPUT)
            page_result=PagesResult()
            need(not allocate(sp,STATE_BYTES,c.byref(a),1,1,c.byref(output),c.byref(page_result))
                 and bytes(sb)==state and bytes(ab)==malformed and output.value==INITIAL_OUTPUT,
                 'malformed allocation host guard differs')

    need(set(code)-visited=={0x09b0434a,0x09b0434f},
         'unexpected unvisited starts '+repr([hex(x) for x in sorted(set(code)-visited)]))
    return {'image_sha256':CORE,'ranges':RANGES,'service_table_slot':'0x48','builds':['-O0','-O2'],
            'merge_cases_per_build':len(merged),'fallback_cases_per_build':len(fallbacks),
            'allocate_pages_cases_per_build':len(allocations),'host_bounds_cases_per_build':2,
            'service_status_counts_per_build':counts,'service_record_routes_per_build':route_counts,
            'service_fallback_cases_per_build':sum(r[-1][0][2] for r in allocations),
            'service_merged_records_per_build':sum(r[-1][0][4] for r in allocations),
            'instruction_starts':len(code),'visited_instruction_starts':len(visited),
            'unvisited_rvas':sorted(pc-BASE for pc in set(code)-visited),
            'fixture_projection_sha256':digest.hexdigest(),
            'scope':'Complete ordinary AllocatePages, first-fit allocation-HOB fallback and conventional merge with native Stage 42 helper instructions; bounded synthetic state/arena, no physical page access or target boot.'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory',type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'))
    a=p.parse_args()
    print(json.dumps(compare(a.inventory,a.llvm_library,Path(__file__).resolve().parents[1]),indent=2))

if __name__=='__main__':main()
