#!/usr/bin/env python3
"""Verify the native InstallPeiMemory and ordinary page-migration path offline."""
import argparse
import ctypes as c
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from verify_amd_map_builder import WideCPU
from verify_apob_memory_map import check_llvm
from verify_pei_core_hob import CORE, BASE, Arena, model_arena
from verify_pei_core_phit import PhitCPU, RANGES as PHIT_RANGES
from verify_pei_memory_placement import (BASE as PLACEMENT_BASE, IMAGE as PLACEMENT_IMAGE,
                                         RANGES as PLACEMENT_RANGES, PlacementCPU,
                                         Fixture, fixtures, call_model, PlacementInput,
                                         Result, Selection, INSTALL_CALL, PEI, SERVICES)
from verify_pmf7 import pinned
from verify_spd_cache_read import ROOT, STACK, STOP, SAVED_REGISTERS, code_ranges, need

INSTALL, MIGRATE, COPY, MEMMOVE = 0x09b03157, 0x09b031a3, 0x09b05506, 0x09b01480
FUNCTIONS = {INSTALL-BASE: MIGRATE-BASE, MIGRATE-BASE: 0x09b0325b-BASE,
             COPY-BASE: 0x09b05528-BASE, MEMMOVE-BASE: 0x09b014b9-BASE}
RANGES = tuple(FUNCTIONS.items())
CALLER_RANGES = ((0x09b03d5a-BASE,0x09b03d70-BASE),(0x09b03d75-BASE,0x09b03d7e-BASE))
STATE, STATE_BYTES, GUARD = 0x3100, 0x148, 8
ARENA, CAPACITY = 0x10000, 0x6000
STATE_INITIAL = bytes((i * 43 + 19) % 256 for i in range(STATE_BYTES+2*GUARD))
ARENA_INITIAL = bytes((i * 71 + i//257 + 11) % 256 for i in range(CAPACITY+2*GUARD))


class CopyProjection(c.Structure):
    _fields_ = [('requested', c.c_bool), ('source', c.c_uint32),
                ('destination', c.c_uint32), ('length', c.c_uint32)]

    def snapshot(self):
        return (self.requested, self.source, self.destination, self.length)


def state_fixture(blocked=0, moved_sign=0, delta=0):
    state = bytearray(STATE_INITIAL)
    state[GUARD+0x69] = blocked
    struct.pack_into('<I',state,GUARD+0x64,ARENA)
    struct.pack_into('<I',state,GUARD+0x120,delta)
    state[GUARD+0x124] = moved_sign
    return bytes(state)


class MemoryCPU(WideCPU):
    def __init__(self, code, image, state, arena=None):
        super().__init__(code, image, (0,), None, 0)
        self.mem[STATE-GUARD:STATE-GUARD+len(state)] = state
        if arena is not None:
            self.mem.extend(bytes(max(0,ARENA+CAPACITY+GUARD-len(self.mem))))
            self.mem[ARENA-GUARD:ARENA-GUARD+len(arena)] = arena
        self.requests = []
        self.backward_copy = False

    def call(self,target):
        need(target in (COPY,MEMMOVE),'unexpected original call')
        if target == COPY:
            st = self.r['esp']
            destination,source,length = (self.load(st+i,4) for i in (0,4,8))
            need(ARENA <= source <= ARENA+CAPACITY-length and
                 ARENA <= destination <= ARENA+CAPACITY-length,
                 'original copy outside ordinary synthetic arena')
            self.requests.append((True,source,destination,length))
        self.push(self.pc)
        self.pc=target

    def move_string(self,size):
        count=self.r['ecx']
        need(count*size <= CAPACITY,'unexpected copy length')
        step=-size if self.df else size
        if count and self.df:
            self.backward_copy=True
        for _ in range(count):
            src,dst=self.r['esi'],self.r['edi']
            need(ARENA <= src <= ARENA+CAPACITY-size and
                 ARENA <= dst <= ARENA+CAPACITY-size,'copy outside arena')
            self.store(dst,self.load(src,size),size)
            self.r['esi']+=step
            self.r['edi']+=step
        self.r['ecx']=0

    def run_function(self,entry,args=(),registers=None):
        self.r.update(SAVED_REGISTERS)
        self.r.update(esp=STACK)
        if registers:
            self.r.update(registers)
        for i,value in enumerate((STOP,*args)):
            self.store(STACK+4*i,value,4)
        self.pc=entry
        for _ in range(500):
            if self.pc==STOP:
                break
            self.step()
        need(self.pc==STOP and self.r['esp']==STACK+4,'original stack mismatch')
        need(all(self.r[k]==v for k,v in SAVED_REGISTERS.items()) and not self.df,
             'preserved register or direction flag mismatch')
        return self.r['eax']

    def install(self,base,length):
        return self.run_function(INSTALL,(STATE+4,base&0xffffffff,base>>32,
                                          length&0xffffffff,length>>32))

    def migrate(self,moved):
        self.run_function(MIGRATE,registers={'ecx':STATE,'edx':moved})
        need(len(self.requests)<=1,'unexpected copy count')
        return self.requests[0] if self.requests else (False,0,0,0)

    def state_bytes(self):
        return bytes(self.mem[STATE-GUARD:STATE+STATE_BYTES+GUARD])

    def arena_bytes(self):
        return bytes(self.mem[ARENA-GUARD:ARENA+CAPACITY+GUARD])


class PlacementInstallCPU(PlacementCPU):
    def __init__(self,code,image,fixture,state):
        super().__init__(code,image,fixture)
        self.private=PEI-4
        self.mem[self.private-GUARD:self.private+STATE_BYTES+GUARD]=state
        self.store(PEI,SERVICES,4)

    def call(self,target):
        if target==INSTALL_CALL:
            st=self.r['esp']
            need(self.load(st,4)==PEI,'wrong native installation argument')
            self.install=(self.load(st+4,8),self.load(st+12,8))
            self.push(self.pc)
            self.pc=INSTALL
        else:
            super().call(target)

    def state_bytes(self):
        return bytes(self.mem[self.private-GUARD:self.private+STATE_BYTES+GUARD])


def allocate_state(data):
    buf=(c.c_uint8*len(data)).from_buffer_copy(data)
    return buf,c.cast(c.byref(buf,GUARD),c.POINTER(c.c_uint8))


def init_models(lib):
    install=lib.pei_core_install_memory_model
    install.argtypes=[c.POINTER(c.c_uint8),c.c_size_t,c.c_uint64,c.c_uint64,c.POINTER(c.c_uint32)]
    install.restype=c.c_bool
    migrate=lib.pei_core_migrate_pages_model
    migrate.argtypes=[c.POINTER(c.c_uint8),c.c_size_t,c.POINTER(Arena),c.c_uint8,c.POINTER(CopyProjection)]
    migrate.restype=c.c_bool
    return install,migrate


def call_install(model,state,base,length):
    result=c.c_uint32(0xa5a5a5a5)
    need(model(state,STATE_BYTES,base,length,c.byref(result)),'valid install fixture rejected')
    return result.value


def status_counts(requests,states):
    counts={'copy_requests':0,'no_copy_requests':0,'same_address_requests':0,
            'lower_destination':0,'upper_or_equal_destination':0}
    for req,state in zip(requests,states):
        if not req[0]:
            counts['no_copy_requests']+=1
            continue
        counts['copy_requests']+=1
        counts['same_address_requests']+=req[1]==req[2]
        counts['upper_or_equal_destination']+=bool(state[GUARD+0x140])
        counts['lower_destination']+=not bool(state[GUARD+0x140])
    return counts


def compare(inventory,fd,llvm):
    path=inventory/'local-only/pe'/f'{CORE}.efi'
    image=pinned(path,CORE)
    need(image[0x5650:0x5658]==b'PEI SERV' and
         struct.unpack_from('<I',image,0x5650+0x44)[0]==INSTALL,'wrong InstallPeiMemory slot')
    code=code_ranges(path,image,BASE,RANGES)
    check_llvm(code,image,llvm,BASE)
    callers=code_ranges(path,image,BASE,CALLER_RANGES)
    check_llvm(callers,image,llvm,BASE)
    for pc in (0x09b03d5e,0x09b03d79):
        need(callers[pc][1:]==('call',(hex(MIGRATE),)),'migration caller mismatch')
    phit_code=code_ranges(path,image,BASE,PHIT_RANGES)
    ppath=inventory/'local-only/pe'/f'{PLACEMENT_IMAGE}.efi'
    pimage=pinned(ppath,PLACEMENT_IMAGE)
    placement_code=code_ranges(ppath,pimage,PLACEMENT_BASE,PLACEMENT_RANGES)
    combo=dict(placement_code)
    combo.update({pc:ins for pc,ins in code.items() if INSTALL<=pc<MIGRATE})

    digest=hashlib.sha256()
    visited=set()
    direct=[]
    values=(0,1,0xfff,0x100000001,0xffffffff,0xffffffffffffffff)
    for base,length,blocked in product(values,values,(0,1,255)):
        init=state_fixture(blocked)
        cpu=MemoryCPU(code,image,init)
        result=(cpu.install(base,length),cpu.state_bytes())
        visited.update(cpu.visited)
        direct.append((init,base,length,result))
        digest.update(repr((base,length,blocked,result)).encode())

    repeated=[]
    for blocked, next_gate, args in product((0,1,255),(0,1),
            (((0x100000001,0x1000),(0x200000,0x2000)),
             ((0xffffffffffffffff,2),(0xffffffff,0x100000001)))):
        init=state_fixture(blocked)
        cpu=MemoryCPU(code,image,init)
        first=(cpu.install(*args[0]),cpu.state_bytes())
        cpu.store(STATE+0x69,next_gate,1)
        second=(cpu.install(*args[1]),cpu.state_bytes())
        visited.update(cpu.visited)
        repeated.append((init,next_gate,args,first,second))
        digest.update(repr((blocked,next_gate,args,first,second)).encode())

    migration=[]
    copy_directions={'backward':0,'forward':0,'same_address':0,'none':0}
    # Ordinary fixture addresses stay between the two guard regions. High limbs
    # participate in comparisons, never in the host address mapping.
    for count,dest,moved,sign,high in product((0,1,7,8,15,64,4096,4097),
            (0x12000,0x13000,0x14000),(0,1,128),(0,1),((0,0),(1,0),(0,1))):
        old=0x13000
        old_high,dest_high=high
        delta=0x100
        phit=PhitCPU(phit_code,image,ARENA,old+count-ARENA).project()
        arena=bytearray(ARENA_INITIAL)
        arena[GUARD:GUARD+64]=phit[GUARD:GUARD+64]
        # Synthetic prior page allocation only. Not a recovered AllocatePages path.
        struct.pack_into('<Q',arena,GUARD+16,(old_high<<32)|(old+count))
        struct.pack_into('<Q',arena,GUARD+32,(old_high<<32)|old)
        init=state_fixture(0,sign,delta)
        base=(dest_high<<32)|dest
        length=count+0x345
        cpu=MemoryCPU(code,image,init,arena)
        status=cpu.install(base,length)
        req=cpu.migrate(moved)
        result=(status,req,cpu.state_bytes(),cpu.arena_bytes())
        direction=('none' if not req[0] else 'same_address' if req[1]==req[2] else
                   'backward' if cpu.backward_copy else 'forward')
        copy_directions[direction]+=1
        visited.update(cpu.visited)
        migration.append((init,bytes(arena),base,length,moved,result))
        digest.update(repr((base,length,moved,sign,old_high,result[:3],
                            hashlib.sha256(result[3]).hexdigest())).encode())

    placement=[]
    all_cases=fixtures(ppath,pimage,fd)
    cases=[f for i,f in enumerate(all_cases) if f.install_status==0 and i%38==0]
    cases.extend(all_cases[-2:])
    for index,f in enumerate(cases):
        f=f._replace(install_status=0)
        data=bytearray(state_fixture(index%2))
        struct.pack_into('<I',data,GUARD+4,SERVICES)
        init=bytes(data)
        cpu=PlacementInstallCPU(combo,pimage,f,init)
        result=(cpu.project(),cpu.state_bytes())
        visited.update(cpu.visited & code.keys())
        placement.append((f,init,result))
        digest.update(repr(result).encode())

    with tempfile.TemporaryDirectory(prefix='pei-memory-') as tmp:
        for opt in ('-O0','-O2'):
            library=Path(tmp)/('memory'+opt+'.so')
            sources=('models/pei_core_memory.c','models/pei_core_phit.c','models/pei_memory_placement.c',
                     'models/pei_memory_selection.c','recovered/pei_helpers.c',
                     'recovered/guid_equal.c')
            subprocess.run(['gcc',opt,'-std=c11','-Wall','-Wextra','-Werror','-Wconversion',
                            '-pedantic','-fsanitize=undefined','-fno-sanitize-recover=undefined',
                            '-fPIC','-shared','-include',str(ROOT/'include/recovered.h'),
                            '-I',str(ROOT/'include'),*[str(ROOT/s) for s in sources],
                            '-o',str(library)],check=True)
            lib=c.CDLL(str(library))
            install,migrate=init_models(lib)
            init_phit=lib.pei_core_init_phit_model
            init_phit.argtypes=[c.POINTER(Arena),c.c_uint32]
            init_phit.restype=c.c_bool
            select=lib.pei_memory_select_model
            select.argtypes=[c.c_void_p,c.POINTER(Selection)]
            select.restype=None
            place=lib.pei_memory_placement_model
            place.argtypes=[c.POINTER(PlacementInput),c.c_void_p,c.POINTER(Result)]
            place.restype=c.c_uint32
            for init,base,length,expected in direct:
                buf,state=allocate_state(init)
                status=call_install(install,state,base,length)
                need((status,bytes(buf))==expected,'InstallPeiMemory differs')
            for init,next_gate,args,first,second in repeated:
                buf,state=allocate_state(init)
                status=call_install(install,state,*args[0])
                need((status,bytes(buf))==first,'first registration differs')
                # Synthetic flag transition between requests.
                state[0x69]=next_gate
                status=call_install(install,state,*args[1])
                need((status,bytes(buf))==second,'repeated registration differs')
            for init,initial_arena,base,length,moved,expected in migration:
                buf,state=allocate_state(init)
                arena_bytes,arena=model_arena(ARENA_INITIAL,ARENA)
                initial_top=struct.unpack_from('<Q',initial_arena,GUARD+16)[0]
                initial_free=struct.unpack_from('<Q',initial_arena,GUARD+32)[0]
                need(init_phit(c.byref(arena),(initial_top&0xffffffff)-ARENA),
                     'PHIT initializer rejected')
                # Same bounded synthetic prior-allocation fields as the original path.
                struct.pack_into('<Q',arena_bytes,GUARD+16,initial_top)
                struct.pack_into('<Q',arena_bytes,GUARD+32,initial_free)
                need(bytes(arena_bytes)==initial_arena,'compiled PHIT initialization mismatch')
                status=call_install(install,state,base,length)
                copy=CopyProjection()
                need(migrate(state,STATE_BYTES,c.byref(arena),moved,c.byref(copy)),
                     'valid migration fixture rejected')
                need((status,copy.snapshot(),bytes(buf),bytes(arena_bytes))==expected,
                     'original migration state/copy differs')
            for f,init,expected in placement:
                projected=call_model(select,place,f)
                buf,state=allocate_state(init)
                status=call_install(install,state,*projected[1:3])
                need(status==projected[0] and (projected,bytes(buf))==expected,
                     'placement and native installation composition differs')
            # Host-only guard: reject nonzero copy outside declared arena without mutation.
            init,initial_arena,base,length,moved,_=migration[-1]
            buf,state=allocate_state(init)
            call_install(install,state,base,length)
            before=bytes(buf)
            bytes_c,arena=model_arena(initial_arena,ARENA)
            arena.capacity=64
            copy=CopyProjection()
            need(not migrate(state,STATE_BYTES,c.byref(arena),moved,c.byref(copy))
                 and bytes(buf)==before and bytes(bytes_c)==initial_arena,'host bounds guard differs')

    need(visited==set(code),'unvisited original starts: '+repr(sorted(set(code)-visited)))
    counts=status_counts([r[-1][1] for r in migration],[r[-1][2] for r in migration])
    return {'image_sha256':CORE,'placement_image_sha256':PLACEMENT_IMAGE,
            'ranges':RANGES,'caller_ranges':CALLER_RANGES,'caller_boundaries_crosschecked':len(callers),
            'install_service_table_slot':'0x44','builds':['-O0','-O2'],
            'direct_install_cases_per_build':len(direct),'repeated_install_cases_per_build':len(repeated),
            'migration_cases_per_build':len(migration),
            'placement_install_cases_per_build':len(placement),'host_bounds_cases_per_build':1,
            'instruction_starts':len(code),'visited_instruction_starts':len(visited),
            'migration_outcomes_per_build':counts,'copy_direction_counts_per_build':copy_directions,
            'fixture_projection_sha256':digest.hexdigest(),
            'scope':'InstallPeiMemory state and ordinary page-copy helper; bounded synthetic PHIT/arena, real original copy wrapper and memmove interpretation, Stage 34 installation call composition. No physical access or stack migration.'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory',type=Path)
    p.add_argument('fd',type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'))
    a=p.parse_args()
    print(json.dumps(compare(a.inventory,a.fd.read_bytes(),a.llvm_library),indent=2))

if __name__=='__main__':main()
