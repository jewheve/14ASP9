#!/usr/bin/env python3
"""Verify post-copy PHIT updates and type-2 HOB relocation on bounded memory."""
import argparse
import ctypes as c
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from verify_apob_memory_map import check_llvm
from verify_pei_core_hob import CORE, BASE, Arena, model_arena
from verify_pei_core_phit import PhitCPU, RANGES as INIT_RANGES
from verify_pei_core_memory import (MemoryCPU, STATE, STATE_BYTES, GUARD, ARENA, CAPACITY,
                                    ARENA_INITIAL, state_fixture, allocate_state,
                                    init_models, call_install, RANGES as MIGRATION_RANGES,
                                    CopyProjection)
from verify_spd_cache_read import ROOT, STACK, STOP, SAVED_REGISTERS, code_ranges, need
from verify_pmf7 import pinned

UPDATE_START, UPDATE_STOP = 0x09b01845, 0x09b018c6
UPDATE_RANGE = (UPDATE_START-BASE, UPDATE_STOP-BASE)
RELOCATE, GET_LIST, FIND_TYPE, GET = 0x09b0325b, 0x09b051be, 0x09b051e7, 0x09b04317
FUNCTIONS = {RELOCATE-BASE:0x09b032fa-BASE, GET_LIST-BASE:FIND_TYPE-BASE,
             FIND_TYPE-BASE:0x09b05216-BASE, GET-BASE:0x09b04327-BASE}
FUNCTION_RANGES = tuple(FUNCTIONS.items())
RANGES = (UPDATE_RANGE,*FUNCTION_RANGES)
CALLER_RANGE = (UPDATE_STOP-BASE,0x09b018cb-BASE)
IDT, SERVICES = 0x3400, 0x3500
MASK = (1<<64)-1


def state_for_install(sign=0,delta=0):
    data=bytearray(state_fixture(0,sign,delta))
    struct.pack_into('<I',data,GUARD+4,SERVICES)
    return data


class RelocationCPU(MemoryCPU):
    def __init__(self,code,image,state,arena):
        super().__init__(code,image,state,arena)
        self.store(IDT-4,STATE+4,4)
        self.store(SERVICES+0x30,GET,4)
        self.updated=0
        self.get_calls=0

    def step(self):
        if self.pc==0x09b032ce:
            self.updated+=1
        end,op,args=self.code[self.pc]
        if op=='sidtd':
            self.visited.add(self.pc)
            address=self.addr(args[0])
            self.store(address,0x7ff,2)
            self.store(address+2,IDT,4)
            self.pc=end
        elif op=='leave':
            self.visited.add(self.pc)
            self.r['esp']=self.r['ebp']
            self.r['ebp']=self.pop()
            self.pc=end
        else:
            super().step()

    def call(self,target):
        if target in (GET_LIST,FIND_TYPE,GET):
            if target==GET:
                need(self.load(self.r['esp'],4)==STATE+4,'wrong GetHobList argument')
                self.get_calls+=1
            self.push(self.pc)
            self.pc=target
        else:
            super().call(target)

    def update_phit(self):
        before=self.state_bytes()
        self.r.update(SAVED_REGISTERS)
        self.r.update(ebx=STATE,esp=STACK)
        self.pc=UPDATE_START
        for _ in range(100):
            if self.pc==UPDATE_STOP:
                break
            self.step()
        need(self.pc==UPDATE_STOP and self.r['esp']==STACK and self.r['ecx']==STATE,
             'wrong PHIT update boundary or call argument')
        need(self.state_bytes()==before,'unexpected state write in PHIT slice')

    def relocate(self):
        before=self.state_bytes()
        self.r.update(SAVED_REGISTERS)
        self.r.update(ecx=STATE,esp=STACK)
        self.store(STACK,STOP,4)
        self.pc=RELOCATE
        for _ in range(6000):
            if self.pc==STOP:
                break
            self.step()
        need(self.pc==STOP and self.r['esp']==STACK+4,'relocation stack mismatch')
        need(all(self.r[k]==v for k,v in SAVED_REGISTERS.items()),'relocation register mismatch')
        need(self.state_bytes()==before,'unexpected relocation state write')
        return self.updated,self.get_calls


def hob(kind,length,base=0,index=0):
    data=bytearray((i*29+index*83+7)%256 for i in range(length))
    struct.pack_into('<HHI',data,0,kind,length,0x5a3412ef if kind not in (1,0xffff) else 0)
    if kind==2 or kind in (3,4):
        struct.pack_into('<Q',data,24,base)
    return bytes(data)


def build_arena(init_code,image,old,addresses,layout):
    # Fixed ordinary arena from the original Stage 39 PHIT initializer.
    # The other records and prior allocation fields are synthetic inputs.
    phit=PhitCPU(init_code,image,ARENA,0x5000).project()
    arena=bytearray(ARENA_INITIAL)
    arena[GUARD:GUARD+56]=phit[GUARD:GUARD+56]
    rows=[]
    if layout!=2:
        rows.append(hob(4,48,old,1))
    if layout!=1:
        for i,address in enumerate(addresses):
            rows.append(hob(2,48,address,i+2))
            if i%2==0:
                rows.append(hob(3,48,address,i+11))
    rows.append(hob(0xfffe,24,0,20))
    body=b''.join(rows)
    end=ARENA+56+len(body)
    struct.pack_into('<QQ',arena,GUARD+40,end+8,end)
    arena[GUARD+56:GUARD+56+len(body)+8]=body+hob(0xffff,8)
    return bytes(arena)


def state_for_relocation(start,count,delta,sign):
    init=state_for_install()
    struct.pack_into('<QII',init,GUARD+0x130,start,count,delta)
    init[GUARD+0x140]=sign
    return bytes(init)


def address_cases(start,count):
    end=(start+count)&MASK
    return ((start-1)&MASK,start,(start+1)&MASK,(end-1)&MASK,end,
            (end+1)&MASK,0xffffffff,0x100000000)


def init_relocation_models(lib):
    update=lib.pei_core_update_phit_model
    update.argtypes=[c.POINTER(c.c_uint8),c.c_size_t,c.POINTER(Arena)]
    update.restype=c.c_bool
    relocate=lib.pei_core_relocate_allocation_hobs_model
    relocate.argtypes=[c.POINTER(c.c_uint8),c.c_size_t,c.POINTER(Arena),c.POINTER(c.c_size_t)]
    relocate.restype=c.c_bool
    return update,relocate


def apply_relocate(fn,state,arena):
    updated=c.c_size_t(0x1234)
    need(fn(state,STATE_BYTES,c.byref(arena),c.byref(updated)),'valid relocation rejected')
    return updated.value


def compare(inventory,llvm):
    path=inventory/'local-only/pe'/f'{CORE}.efi'
    image=pinned(path,CORE)
    need(image[0x5650:0x5658]==b'PEI SERV' and
         struct.unpack_from('<I',image,0x5650+0x30)[0]==GET,'wrong GetHobList slot')
    code=code_ranges(path,image,BASE,RANGES)
    check_llvm(code,image,llvm,BASE)
    caller=code_ranges(path,image,BASE,(CALLER_RANGE,))
    check_llvm(caller,image,llvm,BASE)
    need(caller[UPDATE_STOP][1:]==('call',(hex(RELOCATE),)),'wrong post-copy caller')
    init_code=code_ranges(path,image,BASE,INIT_RANGES)
    migration_code=code_ranges(path,image,BASE,MIGRATION_RANGES)
    combo=dict(code)
    combo.update(migration_code)
    visited=set()
    digest=hashlib.sha256()

    phit_cases=[]
    patterns=((0,0,0),(0x12340000,0x5000,0x12344000),
              (0xfffffff0,0x100000020,0x200000010),(MASK,2,0x123456789abcdef0))
    for fields,end,delta,sign in product(patterns,(0,0xffffffff,0x100010038,MASK),
                                      (0,1,0xffffffff),(0,1,255)):
        state=state_for_install(sign,delta)
        struct.pack_into('<QQQ',state,GUARD+0x108,*fields)
        arena=bytearray(build_arena(init_code,image,0,(),1))
        struct.pack_into('<Q',arena,GUARD+48,end)
        cpu=RelocationCPU(code,image,state,arena)
        cpu.update_phit()
        result=cpu.arena_bytes()
        visited.update(cpu.visited)
        phit_cases.append((bytes(state),bytes(arena),result))
        digest.update(repr((fields,end,delta,sign,hashlib.sha256(result).hexdigest())).encode())

    relocate_cases=[]
    intervals=((0,0),(0,1),(0x13000,0x1000),(0xfffffffc,8),
               (0x100000100,0x1000),(MASK-1,8),(0x13000,0xffffffff))
    for interval,delta,sign,layout in product(intervals,(0,1,0x1000,0xffffffff),
                                             (0,1,128),(0,1,2)):
        start,count=interval
        arena=build_arena(init_code,image,start,address_cases(start,count),layout)
        state=state_for_relocation(start,count,delta,sign)
        cpu=RelocationCPU(code,image,state,arena)
        result=cpu.relocate()
        out=cpu.arena_bytes()
        need(result[1]==int(count!=0),'unexpected HOB service call count')
        visited.update(cpu.visited)
        relocate_cases.append((state,arena,result,out))
        digest.update(repr((interval,delta,sign,layout,result,hashlib.sha256(out).hexdigest())).encode())

    composed=[]
    for count,dest,high,moved_case in product((0,1,64,4096,4097),
                                  (0x12000,0x13000,0x14000),((0,0),(1,0),(0,1)),
                                  ((0,0,0),(1,0,0x100),(1,1,0x100))):
        old=0x13000
        old_high,dest_high=high
        old_full=old|(old_high<<32)
        arena=bytearray(build_arena(init_code,image,old_full,address_cases(old_full,count),0))
        struct.pack_into('<Q',arena,GUARD+16,old_full+count)
        struct.pack_into('<Q',arena,GUARD+32,old_full)
        moved,sign,delta=moved_case
        actual_end=struct.unpack_from('<Q',arena,GUARD+48)[0]
        # The list has already been placed in the ordinary arena. Model the
        # stale pre-heap-move end field without executing a stack transfer.
        old_end=(actual_end-delta if sign else actual_end+delta)&MASK
        struct.pack_into('<Q',arena,GUARD+48,old_end)
        state=bytes(state_for_install(sign,delta))
        base=dest|(dest_high<<32)
        length=count+0x345
        cpu=RelocationCPU(combo,image,state,arena)
        status=cpu.install(base,length)
        copy=cpu.migrate(moved)
        after_migration=(cpu.state_bytes(),cpu.arena_bytes())
        cpu.update_phit()
        after_update=cpu.arena_bytes()
        need(struct.unpack_from('<QQ',after_update,GUARD+40)==(actual_end+8,actual_end),
             'post-copy PHIT end/bottom not restored')
        reloc=cpu.relocate()
        final=cpu.arena_bytes()
        visited.update(cpu.visited & code.keys())
        composed.append((state,bytes(arena),base,length,moved,status,copy,after_migration,
                         after_update,reloc,final))
        digest.update(repr((count,dest,high,moved_case,status,copy,reloc,hashlib.sha256(final).hexdigest())).encode())

    with tempfile.TemporaryDirectory(prefix='pei-relocate-') as tmp:
        for opt in ('-O0','-O2'):
            library=Path(tmp)/('reloc'+opt+'.so')
            subprocess.run(['gcc',opt,'-std=c11','-Wall','-Wextra','-Werror','-Wconversion',
                            '-pedantic','-fsanitize=undefined','-fno-sanitize-recover=undefined',
                            '-fPIC','-shared','-I',str(ROOT/'include'),
                            str(ROOT/'models/pei_core_relocation.c'),
                            str(ROOT/'models/pei_core_memory.c'),'-o',str(library)],check=True)
            lib=c.CDLL(str(library))
            update,relocate=init_relocation_models(lib)
            install,migrate=init_models(lib)
            for state,initial,expected in phit_cases:
                sb,sp=allocate_state(state)
                ab,arena=model_arena(initial,ARENA)
                need(update(sp,STATE_BYTES,c.byref(arena)) and bytes(ab)==expected
                     and bytes(sb)==state,'PHIT update differs')
            for state,initial,(expected_count,_),expected in relocate_cases:
                sb,sp=allocate_state(state)
                ab,arena=model_arena(initial,ARENA)
                need(apply_relocate(relocate,sp,arena)==expected_count and bytes(ab)==expected
                     and bytes(sb)==state,'allocation HOB relocation differs')
            for state,initial,base,length,moved,status,copy,after_migration,after_update,reloc,final in composed:
                sb,sp=allocate_state(state)
                ab,arena=model_arena(initial,ARENA)
                need(call_install(install,sp,base,length)==status,'composed install differs')
                result=CopyProjection()
                need(migrate(sp,STATE_BYTES,c.byref(arena),moved,c.byref(result)) and
                     result.snapshot()==copy and (bytes(sb),bytes(ab))==after_migration,
                     'composed migration differs')
                need(update(sp,STATE_BYTES,c.byref(arena)) and bytes(ab)==after_update,
                     'composed PHIT update differs')
                need(apply_relocate(relocate,sp,arena)==reloc[0] and bytes(ab)==final
                     and bytes(sb)==after_migration[0],'composed relocation differs')
            # Host-only malformed-list checks. No record is changed on rejection.
            state=state_for_relocation(0x13000,4096,1,1)
            for malformed in (b'\x01\x00\x00\x00'+bytes(4),
                              hob(1,8)+struct.pack('<HHI',2,8,0)+hob(0xffff,8),
                              hob(1,8)+b'\x02\x00\x30\x00'+bytes(4)):
                initial=bytes(GUARD)+malformed+bytes(GUARD)
                sb,sp=allocate_state(state)
                ab,arena=model_arena(initial,ARENA)
                result=c.c_size_t()
                need(not relocate(sp,STATE_BYTES,c.byref(arena),c.byref(result))
                     and bytes(ab)==initial and bytes(sb)==state,'malformed host guard differs')
            initial=bytes(2*GUARD+55)
            sb,sp=allocate_state(state)
            ab,arena=model_arena(initial,ARENA)
            need(not update(sp,STATE_BYTES,c.byref(arena)) and bytes(ab)==initial,
                 'short PHIT host guard differs')

    need(visited==set(code),'unvisited original starts: '+repr(sorted(set(code)-visited)))
    return {'image_sha256':CORE,'ranges':RANGES,'phit_update_range':UPDATE_RANGE,
            'relocation_function_ranges':FUNCTION_RANGES,'caller_range':CALLER_RANGE,
            'builds':['-O0','-O2'],'phit_cases_per_build':len(phit_cases),
            'relocation_cases_per_build':len(relocate_cases),'composed_cases_per_build':len(composed),
            'direct_relocation_updates_per_build':sum(r[2][0] for r in relocate_cases),
            'composed_relocation_updates_per_build':sum(r[-2][0] for r in composed),
            'host_bounds_cases_per_build':4,'instruction_starts':len(code),
            'visited_instruction_starts':len(visited),'fixture_projection_sha256':digest.hexdigest(),
            'scope':'Post-copy PHIT slice and complete ordinary type-2 allocation HOB relocation, original GetHobList and traversal, bounded synthetic arena and Stage 40 composition; no stack, physical or target runtime migration.'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory',type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'))
    a=p.parse_args()
    print(json.dumps(compare(a.inventory,a.llvm_library),indent=2))

if __name__=='__main__':main()
