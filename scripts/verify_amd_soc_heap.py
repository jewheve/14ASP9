#!/usr/bin/env python3
"""Differentially compare the original heap GUID HOB caller and consumers.

Only fully initialized synthetic memory is used; native copy and fill
instructions are interpreted across two pinned images, never executed natively.
"""
import argparse
import ctypes as c
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from test_spd_read import CPU as BasicCPU
from verify_pei_core_allocation import AllocationCPU, hob
from verify_pei_core_guid import guid_hob
from verify_pei_core_hob import (CORE, BASE as CORE_BASE, CREATE, GET, TABLE_OFFSET,
                                 Arena, initial, model_arena, FUNCTIONS as CORE_FUNCTIONS)
from verify_pei_core_memory import ARENA, GUARD, STATE
from verify_pei_core_pages import state_fixture
from verify_rea_apob import SOC, BASE
from verify_spd_cache_read import ROOT, STOP, SAVED_REGISTERS, code_ranges, need
from verify_pmf7 import pinned
from verify_apob_memory_map import check_llvm

ALLOC, FIND, LOCATE = 0x09bd4a79, 0x09bd4b2d, 0x09bd4b6e
BUILDER, WRAPPER, GET_LIST, SCAN, SEARCH, EQUAL = (0x09bd1766, 0x09bd172e,
        0x09bd16a4, 0x09bd16cd, 0x09bd16fb, 0x09bd1652)
COPY, MOVE, FILL = 0x09bd1676, 0x09bd0ea0, 0x09bd0f40
FUNCTIONS = {a-BASE:z-BASE for a,z in (
    (ALLOC,FIND),(FIND,LOCATE),(LOCATE,0x09bd4b99),(BUILDER,0x09bd1798),
    (WRAPPER,BUILDER),(GET_LIST,SCAN),(SCAN,SEARCH),(SEARCH,WRAPPER),
    (EQUAL,COPY),(COPY,0x09bd1693),(MOVE,0x09bd0ed9),(FILL,0x09bd0f55))}
RANGES = tuple(FUNCTIONS.items())
CORE_RANGES = tuple(CORE_FUNCTIONS.items())
GUID_VA = 0x09bd98f0
GUID = bytes.fromhex('1a167dd9cd16da4ab9f6aec3f9fccc2c')
SIGNATURE = 0x50414548
REQUEST = 0x3800
SYN_STACK = 0x30000
STACK_START, STACK_END = SYN_STACK-0x200, SYN_STACK+0x10080
LARGE_CAPACITY = 0x11000
REQUEST_GUARD = 8

class Result(c.Structure):
    _fields_ = [(name,c.c_uint32) for name in ('status','lookup_calls','create_requests',
        'create_length','create_status','service_address','copy_bytes','zero_bytes')]
    def snapshot(self):
        return tuple(getattr(self,k) for k,_ in self._fields_)

class HeapCPU(AllocationCPU):
    def __init__(self,code,soc,core,state,arena):
        super().__init__(code,soc,state,arena)
        self.soc,self.core = soc,core
        self.arena_size=len(arena)
        self.mem.extend(bytes(max(0,STACK_END-len(self.mem))))
        self.mem[STACK_START:STACK_END]=bytes((i*67+19)%256 for i in range(STACK_END-STACK_START))
        self.gets=0
        self.creates=[]
        self.copy_events=[]
        self.fill_events=[]
        self.pending_create=None

    def load(self,address,size):
        for base,image in ((BASE,self.soc),(CORE_BASE,self.core)):
            if base<=address<=base+len(image)-size:
                off=address-base
                return int.from_bytes(image[off:off+size],'little')
        return BasicCPU.load(self,address,size)

    def arena_bytes(self):
        return bytes(self.mem[ARENA-GUARD:ARENA-GUARD+self.arena_size])

    def in_span(self,address,length,stack=False):
        cap=self.arena_size-2*GUARD
        return (ARENA<=address<=ARENA+cap-length or
                (stack and STACK_START<=address<=STACK_END-length))

    def step(self):
        if self.pending_create and self.pc==self.pending_create[0]:
            _,kind,length,out=self.pending_create
            self.creates.append((kind,length,self.r['eax'],self.load(out,4)))
            self.pending_create=None
        end,op,args=self.code[self.pc]
        if op=='rep' and args[0].startswith('stos '):
            self.visited.add(self.pc)
            need(self.pc==0x09bd0f4d and not self.df,'unexpected fill instruction')
            address,count=self.r['edi'],self.r['ecx']
            need(self.in_span(address,count),'fill outside bounded arena')
            self.mem[address:address+count]=bytes([self.r['eax']&255])*count
            self.r['edi']+=count;self.r['ecx']=0;self.pc=end
        else:
            super().step()

    def move_string(self,size):
        count=self.r['ecx']
        need(count*size<=0x10000,'unexpected copy length')
        direction=-size if self.df else size
        for _ in range(count):
            src,dst=self.r['esi'],self.r['edi']
            need(self.in_span(src,size,True) and self.in_span(dst,size),'copy outside bounded fixture')
            self.store(dst,self.load(src,size),size)
            self.r['esi']+=direction;self.r['edi']+=direction
        self.r['ecx']=0

    def call(self,target):
        sp=self.r['esp']
        if target==GET:
            need(self.load(sp,4)==STATE+4,'wrong GetHobList argument')
            self.gets+=1
        elif target==CREATE:
            need(self.load(sp,4)==STATE+4 and self.pending_create is None,'wrong CreateHob state')
            kind,length,out=(self.load(sp+i,4) for i in (4,8,12))
            need(kind==4,'wrong heap HOB request type')
            self.pending_create=(self.pc,kind,length,out)
        elif target==COPY:
            self.copy_events.append((self.r['ecx'],self.r['edx'],self.load(sp,4)))
        elif target==FILL:
            self.fill_events.append(tuple(self.load(sp+i,4) for i in (0,4,8)))
        need(target in (GET,CREATE) or target-BASE in FUNCTIONS,'unexpected call target')
        self.push(self.pc);self.pc=target

    def run(self,entry,args=(),registers=None):
        self.r.update(SAVED_REGISTERS);self.r.update(esp=SYN_STACK)
        if registers:
            self.r.update(registers)
        for i,v in enumerate((STOP,*args)):
            self.store(SYN_STACK+4*i,v,4)
        self.pc=entry
        for _ in range(10000):
            if self.pc==STOP:break
            self.step()
        need(self.pc==STOP and self.r['esp']==SYN_STACK+4 and self.pending_create is None,
             'heap routine did not restore stack')
        need(all(self.r[k]==v for k,v in SAVED_REGISTERS.items()) and not self.df,
             'heap preserved register/DF mismatch')
        return self.r['eax']

    def request(self,data):
        init=bytes((i*31+3)%256 for i in range(2*REQUEST_GUARD+len(data)))
        self.mem[REQUEST-REQUEST_GUARD:REQUEST+len(data)+REQUEST_GUARD]=init
        self.mem[REQUEST:REQUEST+len(data)]=data

    def request_bytes(self,length):
        return bytes(self.mem[REQUEST-REQUEST_GUARD:REQUEST+length+REQUEST_GUARD])

    def allocate(self,size,tail):
        self.store(SYN_STACK-18,tail,2)
        status=self.run(ALLOC,registers={'ecx':REQUEST})
        need(len(self.creates)<=1 and len(self.copy_events)<=1 and len(self.fill_events)<=1,
             'unexpected repeated heap operations')
        length,created,pointer=0,0,0
        if self.creates:
            _,length,created,pointer=self.creates[0]
        copy_bytes=0
        if self.copy_events:
            dst,src,copy_bytes=self.copy_events[0]
            need(dst==pointer+24 and src==SYN_STACK-32 and copy_bytes==size+16,'wrong copy request')
        zero_bytes=0
        if self.fill_events:
            dst,zero_bytes,value=self.fill_events[0]
            need(dst==pointer+40 and zero_bytes==size and value==0,'wrong fill request')
        return (status,self.gets,len(self.creates),length,created,pointer,copy_bytes,zero_bytes)

def heap_hob(handle,size=8,valid=1,signature=SIGNATURE,guid=GUID,persistence=7):
    # The declared size field is tested independently of the record length.
    h=bytearray(guid_hob(guid,48,3))
    struct.pack_into('<IIIBBH',h,24,signature,handle,size,persistence,valid,0x9876)
    return bytes(h)

def layouts():
    return (
        (),
        (heap_hob(1),),
        (heap_hob(1,valid=0),),
        (heap_hob(1,signature=0),),
        (heap_hob(1,guid=bytes(16)),),
        (heap_hob(1,valid=0),heap_hob(1,signature=1),heap_hob(1,0x12345678)),
        (heap_hob(0,0,persistence=0),heap_hob(0xffffffff,0xffffffff)),
        (hob(3,48),heap_hob(1,7),heap_hob(1,8),hob(0xfffe,24)),
        (heap_hob(2,1),heap_hob(1,valid=2),heap_hob(2,9)),
    )

def make_arena(rows,space,capacity):
    data=bytearray(initial(ARENA,capacity,0))
    body=b''.join(rows)
    end=ARENA+56+len(body);bottom=end+8
    struct.pack_into('<QQQ',data,GUARD+32,bottom+space,bottom,end)
    data[GUARD+56:GUARD+56+len(body)+8]=body+hob(0xffff,8)
    return bytes(data)

def request_buffer(initial_bytes):
    buf=(c.c_uint8*len(initial_bytes)).from_buffer_copy(initial_bytes)
    return buf,c.cast(c.byref(buf,REQUEST_GUARD),c.POINTER(c.c_uint8))

def models(lib):
    find=lib.amd_soc_heap_find_model
    find.argtypes=[c.POINTER(Arena),c.c_uint32,c.POINTER(c.c_uint32)];find.restype=c.c_bool
    locate=lib.amd_soc_heap_locate_model
    locate.argtypes=[c.POINTER(Arena),c.POINTER(c.c_uint8),c.c_size_t,c.POINTER(c.c_uint32)];locate.restype=c.c_bool
    alloc=lib.amd_soc_heap_allocate_model
    alloc.argtypes=[c.POINTER(Arena),c.POINTER(c.c_uint8),c.c_size_t,c.c_uint16,c.POINTER(Result)];alloc.restype=c.c_bool
    return find,locate,alloc

def compare(inv,llvm):
    socpath=inv/'local-only/pe'/f'{SOC}.efi';corepath=inv/'local-only/pe'/f'{CORE}.efi'
    soc=pinned(socpath,SOC);core=pinned(corepath,CORE)
    need(soc[GUID_VA-BASE:GUID_VA-BASE+16]==GUID,'wrong heap GUID')
    need(core[TABLE_OFFSET:TABLE_OFFSET+8]==b'PEI SERV' and
         struct.unpack_from('<II',core,TABLE_OFFSET+0x30)==(GET,CREATE),'wrong Core service slots')
    sc=code_ranges(socpath,soc,BASE,RANGES);check_llvm(sc,soc,llvm,BASE)
    cc=code_ranges(corepath,core,CORE_BASE,CORE_RANGES);check_llvm(cc,core,llvm,CORE_BASE)
    code={**sc,**cc};need(len(code)==len(sc)+len(cc),'overlapping code ranges')
    state=state_fixture();visited=set();digest=hashlib.sha256()
    counts={'find':0,'locate':0,'allocate':0}
    find_counts={'found':0,'not_found':0};alloc_status={};create_status={}
    with tempfile.TemporaryDirectory(prefix='soc-heap-') as tmp:
        compiled=[]
        for opt in ('-O0','-O2'):
            lib=Path(tmp)/('heap'+opt+'.so')
            subprocess.run(['gcc',opt,'-std=c11','-Wall','-Wextra','-Werror','-Wconversion','-pedantic','-fsanitize=undefined','-fno-sanitize-recover=undefined','-shared','-fPIC','-I',str(ROOT/'include'),*[str(ROOT/'models'/s) for s in ('amd_soc_heap.c','pei_core_hob.c','pei_core_guid.c','apob_hob_build.c')],'-o',str(lib)],check=True)
            compiled.append(models(c.CDLL(str(lib))))
        for rows,handle in product(layouts(),(0,1,2,0x12345678,0xffffffff)):
            arena=make_arena(rows,96,0x1000)
            cpu=HeapCPU(code,soc,core,state,arena)
            ptr=cpu.run(FIND,registers={'ecx':handle})
            need(cpu.gets==1 and cpu.state_bytes()==state and cpu.arena_bytes()==arena,'find effects differ')
            visited.update(cpu.visited);counts['find']+=1;find_counts['found' if ptr else 'not_found']+=1
            cpu=HeapCPU(code,soc,core,state,arena)
            cpu.request(struct.pack('<III',handle,0xa5a5a5a5,0x5a5a5a5a));before=cpu.request_bytes(12)
            ret=cpu.run(LOCATE,registers={'ecx':REQUEST})
            after=cpu.request_bytes(12)
            need(cpu.gets==1 and cpu.state_bytes()==state and cpu.arena_bytes()==arena,'locate effects differ')
            visited.update(cpu.visited);counts['locate']+=1
            digest.update(repr((handle,ptr,ret,after,hashlib.sha256(arena).hexdigest())).encode())
            for find,locate,_ in compiled:
                ab,a=model_arena(arena,ARENA);p=c.c_uint32(0xa5a5a5a5)
                need(find(c.byref(a),handle,c.byref(p)) and p.value==ptr and bytes(ab)==arena,'find model differs')
                rb,rp=request_buffer(before);status=c.c_uint32()
                need(locate(c.byref(a),rp,12,c.byref(status)) and
                     (status.value,bytes(rb),bytes(ab))==(ret,after,arena),'locate model differs')
        cases=[]
        for rows,handle,size,persist,mode in product(layouts(),(0,1,2,0xffffffff),(0,1,7,8,33,64,4096),(1,8),('empty','short','exact','extra')):
            aligned=(size+47)&~7
            space={'empty':0,'short':aligned-1,'exact':aligned,'extra':aligned+48}[mode]
            cases.append((rows,handle,size,persist,space,0x6000))
        for rows,persist in product((layouts()[0],layouts()[1]),range(10)):
            cases.append((rows,1,8,persist,96,0x1000))
        # Ordinary upper boundary and actual native invalid length rejection.
        for size,space in product((0xffcf,0xffd0,0xffd1,0xffd7),(0,0xfff8)):
            cases.append(((),1,size,7,space,LARGE_CAPACITY))
        for i,(rows,handle,size,persist,space,capacity) in enumerate(cases):
            arena=make_arena(rows,space,capacity)
            cpu=HeapCPU(code,soc,core,state,arena)
            cpu.request(struct.pack('<IIBI',size,handle,persist,0x87654321));before=cpu.request_bytes(13)
            tail=(i*137+0x1357)&0xffff
            proj=cpu.allocate(size,tail);after=cpu.request_bytes(13);out=cpu.arena_bytes()
            need(cpu.state_bytes()==state,'allocation private state differs')
            visited.update(cpu.visited);counts['allocate']+=1
            alloc_status[hex(proj[0])]=alloc_status.get(hex(proj[0]),0)+1
            if proj[2]:create_status[hex(proj[4])]=create_status.get(hex(proj[4]),0)+1
            digest.update(repr((handle,size,persist,space,tail,proj,after,hashlib.sha256(out).hexdigest())).encode())
            for _,_,allocate in compiled:
                ab,a=model_arena(arena,ARENA);rb,rp=request_buffer(before);r=Result()
                need(allocate(c.byref(a),rp,13,tail,c.byref(r)), 'valid heap fixture rejected')
                need((r.snapshot(),bytes(rb),bytes(ab))==(proj,after,out),
                     'heap allocation differs: '+repr((handle,size,persist,space,r.snapshot(),proj)))
        # Compose actual allocation, lookup, locate, and duplicate rejection
        # on the same updated synthetic HOB arena. Each call starts with a
        # fresh guarded stack but consumes all the preceding arena bytes.
        composed=0
        for rows,handle,size,extra in product((layouts()[0],layouts()[2],layouts()[4]),
                                              (1,2),(0,1,7,32,512),(0,48)):
            arena=make_arena(rows,((size+47)&~7)+extra,0x1000)
            tail=0x369c
            cpu=HeapCPU(code,soc,core,state,arena)
            cpu.request(struct.pack('<IIBI',size,handle,7,0x12345678));before=cpu.request_bytes(13)
            ap=cpu.allocate(size,tail);after=cpu.request_bytes(13);new=cpu.arena_bytes()
            need(ap[0]==0 and ap[2]==1 and cpu.state_bytes()==state,'composed allocation failed')
            visited.update(cpu.visited)
            cpu=HeapCPU(code,soc,core,state,new)
            found=cpu.run(FIND,registers={'ecx':handle})
            need(found==ap[5]+24 and cpu.arena_bytes()==new and cpu.state_bytes()==state,'created HOB not found')
            visited.update(cpu.visited)
            cpu=HeapCPU(code,soc,core,state,new)
            cpu.request(struct.pack('<III',handle,0xaaaaaaaa,0xbbbbbbbb));loc_before=cpu.request_bytes(12)
            status=cpu.run(LOCATE,registers={'ecx':REQUEST});loc_after=cpu.request_bytes(12)
            need(status==0 and cpu.arena_bytes()==new and cpu.state_bytes()==state and
                 struct.unpack_from('<III',loc_after,REQUEST_GUARD)==(handle,size,ap[5]+40),'composed locate differs')
            visited.update(cpu.visited)
            cpu=HeapCPU(code,soc,core,state,new)
            cpu.request(struct.pack('<IIBI',size,handle,8,0x4c3d2e1f));dup_before=cpu.request_bytes(13)
            dup=cpu.allocate(size,tail);dup_after=cpu.request_bytes(13)
            need(dup[0]==2 and dup[2]==0 and dup_before==dup_after and cpu.arena_bytes()==new and cpu.state_bytes()==state,
                 'duplicate allocation side effects differ')
            visited.update(cpu.visited)
            for find,locate,allocate in compiled:
                ab,a=model_arena(arena,ARENA)
                rb,rp=request_buffer(before);result=Result()
                need(allocate(c.byref(a),rp,13,tail,c.byref(result)) and
                     (result.snapshot(),bytes(rb),bytes(ab))==(ap,after,new),'composed allocate differs')
                pointer=c.c_uint32()
                need(find(c.byref(a),handle,c.byref(pointer)) and pointer.value==found and bytes(ab)==new,
                     'composed find differs')
                rb,rp=request_buffer(loc_before);status=c.c_uint32()
                need(locate(c.byref(a),rp,12,c.byref(status)) and status.value==0 and
                     bytes(rb)==loc_after and bytes(ab)==new,'composed locate differs')
                rb,rp=request_buffer(dup_before);result=Result()
                need(allocate(c.byref(a),rp,13,tail,c.byref(result)) and
                     (result.snapshot(),bytes(rb),bytes(ab))==(dup,dup_after,new),'composed duplicate differs')
            composed+=1
            digest.update(repr((size,handle,extra,ap,found,loc_after,dup,hashlib.sha256(new).hexdigest())).encode())
        # Native dependency check: fully defined synthetic bytes, including
        # no-op and both overlap directions of the actual copy wrapper.
        copy_cases=0
        arena=make_arena((),96,0x1000)
        for length,delta in product((0,1,2,3,4,5,7,8,31,32,63,128),(-128,-4,-1,0,1,4,128)):
            src=ARENA+0x200;dst=src+delta
            cpu=HeapCPU(code,soc,core,state,arena)
            ret=cpu.run(COPY,(length,),{'ecx':dst,'edx':src})
            expected=bytearray(arena)
            s=GUARD+src-ARENA;d=GUARD+dst-ARENA
            expected[d:d+length]=arena[s:s+length]
            need(ret==dst and cpu.arena_bytes()==expected and cpu.state_bytes()==state,'copy dependency differs')
            visited.update(cpu.visited);copy_cases+=1
            digest.update(repr((length,delta,ret,hashlib.sha256(expected).hexdigest())).encode())
        # Explicit input guard on a short matching GUID record, and short host request.
        small=make_arena((guid_hob(GUID,24,1),),96,0x1000)
        for find,locate,allocate in compiled:
            ab,a=model_arena(small,ARENA);ptr=c.c_uint32(123)
            need(not find(c.byref(a),1,c.byref(ptr)) and ptr.value==123 and bytes(ab)==small,'short heap record accepted')
            req=(c.c_uint8*13)();r=Result()
            need(not allocate(c.byref(a),req,12,0,c.byref(r)) and bytes(ab)==small,'short allocation request accepted')
            status=c.c_uint32(123)
            need(not locate(c.byref(a),req,11,c.byref(status)) and status.value==123 and bytes(ab)==small,
                 'short locate request accepted')
            empty=make_arena((),96,0x1000)
            ab,a=model_arena(empty,ARENA)
            large=struct.pack('<IIBI',0xffd8,1,7,0x13572468)
            req=(c.c_uint8*len(large)).from_buffer_copy(large)
            need(not allocate(c.byref(a),req,13,0,c.byref(r)) and bytes(ab)==empty and bytes(req)==large,
                 'host truncated-record guard accepted unsupported size')
    need(set(code)==visited,'unvisited instructions '+repr([hex(x) for x in sorted(set(code)-visited)]))
    return {'image_sha256':SOC,'core_image_sha256':CORE,'ranges':RANGES,'core_ranges':CORE_RANGES,
        'builds':['-O0','-O2'],'cases_per_build':counts,'find_routes_per_build':find_counts,
        'allocation_status_counts_per_build':alloc_status,'create_status_counts_per_build':create_status,
        'allocate_find_locate_duplicate_sequences_per_build':composed,
        'copy_dependency_cases':copy_cases,'host_bounds_cases_per_build':4,
        'soc_instruction_starts':len(sc),'core_instruction_starts':len(cc),
        'instruction_starts':len(code),'visited_instruction_starts':len(visited),'unvisited_rvas':[],
        'fixture_projection_sha256':digest.hexdigest(),
        'scope':'Ordinary synthetic heap GUID HOB allocation, find and locate, native SOC builder/copy/fill plus actual PeiCore GetHobList/CreateHob; final guarded memory and calls, not target execution or real stack contents.'}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('inventory',type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'))
    a=p.parse_args();print(json.dumps(compare(a.inventory,a.llvm_library),indent=2))
if __name__=='__main__':main()
