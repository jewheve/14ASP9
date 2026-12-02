#!/usr/bin/env python3
"""Compare native ordinary allocation-HOB reuse, creation and splitting."""
import argparse
import ctypes as c
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from verify_pei_core_relocation import (RelocationCPU, GET, GET_LIST, FIND_TYPE,
                                        hob, state_for_install)
from verify_pei_core_hob import (CORE, BASE, Arena, CoreOps, CREATE, model_arena)
from verify_pei_core_memory import (STATE, STATE_BYTES, GUARD, ARENA, CAPACITY,
                                    ARENA_INITIAL)
from verify_pei_core_phit import PhitCPU, RANGES as INIT_RANGES
from verify_spd_cache_read import ROOT, STACK, STOP, SAVED_REGISTERS, code_ranges, need
from verify_apob_memory_map import check_llvm
from verify_pmf7 import pinned
from verify_pei_core_relocation import SERVICES

RECORD, SPLIT, NEW_RECORD, CREATE_WRAPPER, ZERO = (
    0x09b032fa,0x09b03379,0x09b052bd,0x09b05257,0x09b014c0)
FUNCTIONS={RECORD-BASE:SPLIT-BASE,SPLIT-BASE:0x09b0342b-BASE,
           NEW_RECORD-BASE:0x09b0530d-BASE,CREATE_WRAPPER-BASE:0x09b0528f-BASE,
           GET_LIST-BASE:FIND_TYPE-BASE,FIND_TYPE-BASE:0x09b05216-BASE,
           GET-BASE:CREATE-BASE,CREATE-BASE:0x09b043c9-BASE,
           ZERO-BASE:0x09b014dd-BASE}
RANGES=tuple(FUNCTIONS.items())
MASK=(1<<64)-1


class RecordResult(c.Structure):
    _fields_=[('route',c.c_uint32),('address',c.c_uint32),('create_status',c.c_uint32)]

    def snapshot(self):
        return self.route,self.address,self.create_status


class SplitResult(c.Structure):
    _fields_=[('requests',c.c_size_t),('record',RecordResult*2)]

    def snapshot(self):
        return tuple(self.record[i].snapshot() for i in range(self.requests))


class AllocationCPU(CoreOps,RelocationCPU):
    def __init__(self,code,image,state,arena):
        super().__init__(code,image,state,arena)
        self.store(SERVICES+0x34,CREATE,4)
        self.record_events=[]
        self.create_events=[]
        self.pending=None

    def step(self):
        if self.pending and self.pc==self.pending[0]:
            _,out=self.pending
            self.create_events.append((self.r['eax'],self.load(out,4)))
            self.pending=None
        if self.pc==0x09b03343:
            self.record_events.append((1,self.r['esi'],0))
        elif self.pc==0x09b052cc:
            status,pointer=self.create_events[-1]
            success=not(status&0x80000000)
            need(self.r['eax']==(pointer if success else 0),'CreateHob wrapper mismatch')
            self.record_events.append((2 if success else 0,pointer if success else 0,status))
        end,op,args=self.code[self.pc]
        if op=='rep' and args[0].startswith('stos '):
            self.visited.add(self.pc)
            size=4 if 'dword' in args[0] else 1
            count=self.r['ecx']
            need(not self.df and count*size<=16,'unexpected zero helper span')
            for _ in range(count):
                address=self.r['edi']
                need(ARENA<=address<=ARENA+CAPACITY-size,'zero outside bounded arena')
                self.store(address,self.r['eax'],size)
                self.r['edi']+=size
            self.r['ecx']=0
            self.pc=end
        elif op=='jns':
            self.visited.add(self.pc)
            self.pc=int(args[0],0) if not self.s else end
        else:
            super().step()

    def call(self,target):
        if target in (RECORD,SPLIT,NEW_RECORD,CREATE_WRAPPER,ZERO,CREATE):
            if target==CREATE:
                st=self.r['esp']
                need(self.load(st,4)==STATE+4 and self.pending is None,
                     'wrong CreateHob argument')
                need((self.load(st+4,4),self.load(st+8,4))==(2,48),
                     'unexpected HOB request')
                self.pending=(self.pc,self.load(st+12,4))
            self.push(self.pc)
            self.pc=target
        else:
            super().call(target)

    def run_allocation(self,entry,args,registers):
        self.r.update(SAVED_REGISTERS)
        self.r.update(esp=STACK)
        self.r.update(registers)
        for i,value in enumerate((STOP,*args)):
            self.store(STACK+4*i,value,4)
        self.pc=entry
        for _ in range(8000):
            if self.pc==STOP:
                break
            self.step()
        need(self.pc==STOP and self.r['esp']==STACK+4 and self.pending is None,
             'allocation stack or pending call mismatch')
        need(all(self.r[k]==v for k,v in SAVED_REGISTERS.items()) and not self.df,
             'allocation register mismatch')
        return self.r['eax']

    def record(self,typ,base,length):
        self.run_allocation(RECORD,(base&0xffffffff,base>>32,length&0xffffffff,length>>32),
                            {'ecx':typ})
        need(len(self.record_events)==1,'record route count')
        return self.record_events[0]

    def split(self,address,typ,base,length):
        self.run_allocation(SPLIT,(base&0xffffffff,base>>32,length&0xffffffff,length>>32),
                            {'ecx':address,'edx':typ})
        return tuple(self.record_events)


def allocation_hob(base,length,typ,index=0):
    data=bytearray(hob(2,48,base,index))
    struct.pack_into('<QI',data,32,length,typ)
    return bytes(data)


def arena_fixture(init_code,image,rows,free):
    initial=PhitCPU(init_code,image,ARENA,0x5000).project()
    arena=bytearray(ARENA_INITIAL)
    arena[GUARD:GUARD+56]=initial[GUARD:GUARD+56]
    body=b''.join(rows)
    end=ARENA+56+len(body)
    bottom=end+8
    struct.pack_into('<QQQ',arena,GUARD+32,bottom+free,bottom,end)
    arena[GUARD+56:GUARD+56+len(body)+8]=body+hob(0xffff,8)
    return bytes(arena)


def layouts():
    return (
        (hob(4,48,0x1234,1),),
        (hob(0xfffe,24,0,2),hob(3,48,0x1234,3)),
        (hob(0xfffe,24,0,2),hob(0xfffe,48,0,4),hob(0xfffe,48,0,5)),
        (hob(0xfffe,48,0,4),hob(4,48,0,5)),
    )


def allocation_models(lib):
    record=lib.pei_core_record_allocation_model
    record.argtypes=[c.POINTER(Arena),c.c_uint32,c.c_uint64,c.c_uint64,c.POINTER(RecordResult)]
    record.restype=c.c_bool
    split=lib.pei_core_split_allocation_model
    split.argtypes=[c.POINTER(Arena),c.c_uint32,c.c_uint32,c.c_uint64,c.c_uint64,c.POINTER(SplitResult)]
    split.restype=c.c_bool
    return record,split


def compare(inventory,llvm):
    path=inventory/'local-only/pe'/f'{CORE}.efi'
    image=pinned(path,CORE)
    need(image[0x5650:0x5658]==b'PEI SERV' and
         struct.unpack_from('<II',image,0x5650+0x30)==(GET,CREATE),'wrong PEI service slots')
    code=code_ranges(path,image,BASE,RANGES)
    check_llvm(code,image,llvm,BASE)
    init_code=code_ranges(path,image,BASE,INIT_RANGES)
    state=bytes(state_for_install())
    direct=[]
    splitting=[]
    digest=hashlib.sha256()
    visited=set()
    counts={'reused':0,'created':0,'failed':0}

    def count_routes(events):
        for event in events:
            counts[{0:'failed',1:'reused',2:'created'}[event[0]]]+=1

    for layout,free,args,typ in product(layouts(),(0,47,48,96),
            ((0,0),(0xffffffff,0x100000001),(0x1234567800000000,MASK)),(0,7,10,0xffffffff)):
        base,length=args
        arena=arena_fixture(init_code,image,layout,free)
        cpu=AllocationCPU(code,image,state,arena)
        result=cpu.record(typ,base,length)
        out=cpu.arena_bytes()
        need(cpu.state_bytes()==state,'unexpected state modification')
        visited.update(cpu.visited)
        direct.append((arena,typ,base,length,result,out))
        count_routes((result,))
        digest.update(repr((layout,free,args,typ,result,hashlib.sha256(out).hexdigest())).encode())

    target=ARENA+56
    for old,layout,free,section,typ in product(
            ((0x120000,0x3000),(0xfffff800,0x3000),(0x100001000,0x3000),(MASK-0x1fff,0x3000)),
            layouts(),(0,48,96),((0,0x3000),(0,0x1000),(0x1000,0x2000),(0x1000,0x1000),(0x1000,0)),
            (0,10)):
        old_base,old_length=old
        offset,length=section
        base=(old_base+offset)&MASK
        rows=(allocation_hob(old_base,old_length,7,8),*layout)
        arena=arena_fixture(init_code,image,rows,free)
        cpu=AllocationCPU(code,image,state,arena)
        result=cpu.split(target,typ,base,length)
        out=cpu.arena_bytes()
        need(cpu.state_bytes()==state,'unexpected split state modification')
        visited.update(cpu.visited)
        splitting.append((arena,typ,base,length,result,out))
        count_routes(result)
        digest.update(repr((old,layout,free,section,typ,result,hashlib.sha256(out).hexdigest())).encode())

    with tempfile.TemporaryDirectory(prefix='pei-alloc-') as tmp:
        for opt in ('-O0','-O2'):
            library=Path(tmp)/('allocation'+opt+'.so')
            subprocess.run(['gcc',opt,'-std=c11','-Wall','-Wextra','-Werror','-Wconversion',
                            '-pedantic','-fsanitize=undefined','-fno-sanitize-recover=undefined',
                            '-fPIC','-shared','-I',str(ROOT/'include'),str(ROOT/'models/pei_core_allocation.c'),
                            str(ROOT/'models/pei_core_hob.c'),'-o',str(library)],check=True)
            lib=c.CDLL(str(library))
            record,split=allocation_models(lib)
            for arena,typ,base,length,result,expected in direct:
                ab,a=model_arena(arena,ARENA)
                out=RecordResult()
                need(record(c.byref(a),typ,base,length,c.byref(out))
                     and out.snapshot()==result and bytes(ab)==expected,'record projection differs')
            for arena,typ,base,length,result,expected in splitting:
                ab,a=model_arena(arena,ARENA)
                out=SplitResult()
                need(split(c.byref(a),target,typ,base,length,c.byref(out))
                     and out.snapshot()==result and bytes(ab)==expected,'split projection differs')
            # Malformed list/unknown target host-only guards.
            arena=bytearray(arena_fixture(init_code,image,(hob(0xfffe,24),),96))
            struct.pack_into('<H',arena,GUARD+56+2,0)
            ab,a=model_arena(bytes(arena),ARENA)
            need(not record(c.byref(a),7,0,0,c.byref(RecordResult()))
                 and bytes(ab)==arena,'record malformed guard differs')
            arena=arena_fixture(init_code,image,(),96)
            ab,a=model_arena(arena,ARENA)
            need(not split(c.byref(a),target,7,0,0,c.byref(SplitResult()))
                 and bytes(ab)==arena,'split target guard differs')

    need(set(code)-visited=={0x09b0434a,0x09b0434f},'unexpected unvisited starts')
    return {'image_sha256':CORE,'ranges':RANGES,'builds':['-O0','-O2'],
            'record_cases_per_build':len(direct),'split_cases_per_build':len(splitting),
            'record_routes_per_build':counts,'host_bounds_cases_per_build':2,
            'instruction_starts':len(code),'visited_instruction_starts':len(visited),
            'unvisited_rvas':sorted(pc-BASE for pc in set(code)-visited),
            'fixture_projection_sha256':digest.hexdigest(),
            'scope':'Ordinary allocation-HOB reuse/new record and remainder splitting; bounded synthetic arena, actual native list and CreateHob instruction paths, no physical memory access.'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory',type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'))
    a=p.parse_args()
    print(json.dumps(compare(a.inventory,a.llvm_library),indent=2))

if __name__=='__main__':main()
