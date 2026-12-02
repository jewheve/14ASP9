#!/usr/bin/env python3
"""Compare the original PEI Core ordinary HOB services and composed APOB writer."""
import argparse
import ctypes as c
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from typing import NamedTuple

from verify_amd_map_builder import WideCPU
from verify_apob_memory_map import check_llvm, hob
from verify_apob_writer import Fixture, Input, Result, RANGES as WRITER_RANGES
from verify_apob_hob_build import (ComposedCPU, Service, BuildResult, model_calls,
                                   RANGES as SOC_RANGES, PEI, GET_SERVICE, CREATE_SERVICE)
from verify_rea_apob import SOC, BASE as SOC_BASE, APOB_HOB
from verify_pmf7 import pinned
from verify_spd_cache_read import ROOT, STACK, STOP, SAVED_REGISTERS, code_ranges, need

CORE = '335c8fdf3f9b4fa69df7db36c0da2dafc264743c7a03322efe43293d1c973874'
BASE = 0x09b01220
TABLE_OFFSET = 0x5650
GET, CREATE = 0x09b04317, 0x09b04327
RANGES = ((GET-BASE,CREATE-BASE),(CREATE-BASE,0x09b043c9-BASE))
FUNCTIONS = dict(RANGES)
OUT = 0x3700
DIRECT = 0x10000
COMPOSED = 0x4000
GUARD = 8
DIRECT_CAPACITY = 0x10080
COMPOSED_CAPACITY = 0x1400
GUID = APOB_HOB.bytes_le


class Arena(c.Structure):
    _fields_ = [('bytes', c.POINTER(c.c_uint8)), ('capacity', c.c_size_t),
                ('base', c.c_uint32), ('list', c.c_uint32)]


class CoreResult(c.Structure):
    _fields_ = [('status', c.c_uint32), ('address', c.c_uint32)]


def initial(list_address, capacity, free, existing=False, top_high=0, end_high=0):
    data = bytearray((i*37+13)%256 for i in range(capacity+2*GUARD))
    start=GUARD
    next_hob=list_address+56+(40 if existing else 0)
    bottom=next_hob+8
    struct.pack_into('<HHI',data,start,1,56,0)
    struct.pack_into('<QQQ',data,start+32,bottom+free+(top_high<<32),bottom,(end_high<<32)|next_hob)
    if existing:
        data[start+56:start+96]=hob(4,GUID+bytes(16))
    data[start+next_hob-list_address:start+next_hob-list_address+8]=hob(0xffff,b'')
    return bytes(data)


class CoreOps:
    def read(self, operand):
        if operand == "bp":
            return self.r["ebp"] & 0xffff
        return super().read(operand)

    def step(self):
        end,op,args=self.code[self.pc]
        if op not in ('cdq','jg'):
            return super().step()
        self.visited.add(self.pc); self.pc=end
        if op=='cdq':
            self.r['edx']=0xffffffff if self.r['eax'] & 0x80000000 else 0
        elif not self.z and self.s==self.o:
            self.pc=int(args[0],0)


class CoreCPU(CoreOps, WideCPU):
    def __init__(self,code,image,base,init,kind,size,get=False,list_pointer=None):
        super().__init__(code,image,(0,),None,0)
        if len(self.mem)<base+len(init)+64:
            self.mem.extend(bytes(base+len(init)+64-len(self.mem)))
        self.mem[base-GUARD:base-GUARD+len(init)] = init
        self.store(PEI+0x60,base if list_pointer is None else list_pointer,4)
        self.store(OUT,0xa5a5a5a5,4)
        self.pc=GET if get else CREATE
        for n,v in enumerate((STOP,PEI,OUT) if get else (STOP,PEI,kind,size,OUT)):
            self.store(STACK+4*n,v,4)
        self.start=base-GUARD; self.size=len(init)

    def call(self,target):
        raise ValueError('unexpected call in original Core leaf')

    def project(self):
        for _ in range(300):
            if self.pc==STOP: break
            self.step()
        need(self.pc==STOP and self.r['esp']==STACK+4,'Core stack mismatch')
        need(all(self.r[k]==v for k,v in SAVED_REGISTERS.items()),'Core preserved registers mismatch')
        return self.r['eax'],self.load(OUT,4),bytes(self.mem[self.start:self.start+self.size])


class ActualServiceCPU(CoreOps, ComposedCPU):
    def __init__(self,code,image,fixture,init):
        super().__init__(code,image,fixture,{})
        self.mem[COMPOSED-GUARD:COMPOSED-GUARD+len(init)] = init
        self.store(PEI+0x60,COMPOSED,4)
        self.start=COMPOSED-GUARD; self.size=len(init)
        self.native_calls=[]; self.guid_pointer=0; self.pending=None

    def step(self):
        if self.pending and self.pc==self.pending[0]:
            _,kind,size,out=self.pending
            status=self.r['eax']; ptr=self.load(out,4)
            self.native_calls.append((kind,size,status,ptr)); self.pending=None
            if kind==4 and status==0: self.guid_pointer=ptr+24
        return super().step()

    def service_call(self,target):
        st=self.r['esp']
        if target==GET_SERVICE:
            need(self.load(st,4)==PEI,'wrong Core GetHobList pointer')
            self.get_requests+=1; self.push(self.pc); self.pc=GET; return True
        if target==CREATE_SERVICE:
            need(self.load(st,4)==PEI and self.pending is None,'unexpected CreateHob arguments')
            kind,size,out=(self.load(st+i,4) for i in (4,8,12))
            self.pending=(self.pc,kind,size,out); self.push(self.pc); self.pc=CREATE; return True
        return super().service_call(target)

    def call(self,target):
        if target==0x09bd1676:
            st=self.r['esp']; q=self.r['ecx']; source=self.r['edx']
            need(q==self.guid_pointer and self.load(st,4)==4096 and self.load(source,1)==1,'wrong composed copy request')
            self.copy=(self.load(source+8,8),self.load(source+4,4)); self.events.append(15)
            # Only three demonstrated fields are projected; never read 4096 stack bytes.
            self.store(q,1,1); self.store(q+4,self.copy[1],4); self.store(q+8,self.copy[0],8)
            self.r['eax']=q if self.fixture.copy_nonzero else 0; return
        return super().call(target)

    def project_all(self):
        result=self.project(); need(self.pending is None,'unobserved service result')
        return result,tuple(self.native_calls),self.get_requests,bytes(self.mem[self.start:self.start+self.size])


def core_models(lib):
    create=lib.pei_core_create_hob_model; create.restype=c.c_bool; create.argtypes=[c.POINTER(Arena),c.c_uint32,c.c_uint32,c.POINTER(CoreResult)]
    get=lib.pei_core_get_hob_list_model; get.restype=c.c_bool; get.argtypes=[c.POINTER(Arena),c.POINTER(CoreResult)]
    return create,get


def model_arena(init,base,list_pointer=None):
    buf=(c.c_uint8*len(init)).from_buffer_copy(init)
    arena=Arena(c.cast(c.byref(buf,GUARD),c.POINTER(c.c_uint8)),len(init)-2*GUARD,base,base if list_pointer is None else list_pointer)
    return buf,arena


def invoke_core(create,arena,kind,size):
    result=CoreResult(); need(create(c.byref(arena),kind,size,c.byref(result)),'valid arena rejected')
    return result.status,result.address


def invoke_writer(writer,f,available):
    hh=(c.c_uint8*len(f.hobs)).from_buffer_copy(f.hobs)
    inp=Input(f.cpuid,hh,len(hh),f.address,f.signature,(c.c_uint32*5)(*f.lengths),f.found,available,f.copy_nonzero)
    out=Result(); need(writer(c.byref(inp),c.byref(out)),'writer fixture rejected'); return out


def composed_model(lib,f,init):
    create,_=core_models(lib); guid,alloc,writer=model_calls(lib)
    buf,arena=model_arena(init,COMPOSED); requests=[]; present=False
    first=invoke_writer(writer,f,False); events=first.events[:first.event_count]
    def allocate(kind,size):
        status,address=invoke_core(create,arena,kind,size); requests.append((kind,size,status,address))
        ptr=c.cast(c.byref(buf,GUARD+address-COMPOSED),c.POINTER(c.c_uint8)) if status==0 else c.POINTER(c.c_uint8)()
        capacity=arena.capacity-(address-COMPOSED) if status==0 else 0
        return Service(status,status==0,ptr,capacity),address
    if 14 in events:
        service,address=allocate(4,4120); result=BuildResult()
        need(guid(c.byref(service),(c.c_uint8*16).from_buffer_copy(GUID),4096,c.byref(result)),'GUID fixture rejected'); present=result.returned_pointer
        if present:
            out=invoke_writer(writer,f,True); offset=GUARD+address-COMPOSED+24
            buf[offset]=1; struct.pack_into('<IQ',buf,offset+4,out.copy_length,out.copy_address)
    out=invoke_writer(writer,f,present); events=out.events[:out.event_count]
    if 18 in events:
        service,address=allocate(2,48); result=BuildResult()
        need(alloc(c.byref(service),out.allocation_address,out.allocation_length,c.byref(result)),'allocation fixture rejected')
    return out.project(),tuple(requests),int(3 in events),bytes(buf)


def compare(inventory,llvm,source_root):
    path=inventory/'local-only/pe'/f'{CORE}.efi'; image=pinned(path,CORE)
    need(image[TABLE_OFFSET:TABLE_OFFSET+8]==b'PEI SERV' and struct.unpack_from('<I',image,TABLE_OFFSET+12)[0]==0x88,'wrong PEI service table header')
    need(struct.unpack_from('<II',image,TABLE_OFFSET+0x30)==(GET,CREATE),'wrong original service slots')
    # Two original callers copy the entire 0x88-byte service table template.
    caller_ranges=((0x483,0x4a2),(0x734,0x744),(0x260,0x299))
    # Verify exact known references with bytes and separate instruction audit below.
    refs=[i for i in range(len(image)-4) if image[i:i+5]==b'\x68'+(BASE+TABLE_OFFSET).to_bytes(4,'little')]
    need(refs==[0x497,0x739],'service table reference mismatch')
    callers=code_ranges(path,image,BASE,caller_ranges); check_llvm(callers,image,llvm,BASE)
    for address,operation,argument in ((0x09b016a3,'push','0x88'),(0x09b016b7,'push','0x9b06870'),(0x09b016bd,'call','0x9b01480'),(0x09b01954,'push','0x88'),(0x09b01959,'push','0x9b06870'),(0x09b0195f,'call','0x9b01480')):
        need(callers[address][1:] == (operation,(argument,)), 'service table template copy evidence mismatch')
    code=code_ranges(path,image,BASE,RANGES); check_llvm(code,image,llvm,BASE)
    socpath=inventory/'local-only/pe'/f'{SOC}.efi'; soc=pinned(socpath,SOC)
    combo=dict(code); combo.update(code_ranges(socpath,soc,SOC_BASE,SOC_RANGES+WRITER_RANGES))
    lengths=(0,1,7,8,9,24,48,4120,0xfff8,0xfff9,0xffff,0x10008)
    cases=[]; observed=set(); digest=hashlib.sha256(); statuses={}
    for kind,size,mode,high in product((2,4,0x10004),lengths,('short','exact','extra'),(0,1)):
        aligned=(size+7)&0xfff8; free=max(0,aligned-1) if mode=='short' else aligned+(1 if mode=='extra' else 0)
        init=initial(DIRECT,DIRECT_CAPACITY,free,top_high=high,end_high=high)
        cpu=CoreCPU(code,image,DIRECT,init,kind,size); res=cpu.project(); observed.update(cpu.visited); statuses[hex(res[0])]=statuses.get(hex(res[0]),0)+1
        cases.append((kind,size,init,res)); digest.update(repr((kind,size,mode,high,res[:2],hashlib.sha256(res[2]).hexdigest())).encode())
    getters=[]
    for pointer in (0,1,DIRECT,0x12345678,0xffffffff):
        init=initial(DIRECT,128,0); cpu=CoreCPU(code,image,DIRECT,init,0,0,True,pointer); result=cpu.project(); observed.update(cpu.visited); getters.append((pointer,init,result)); digest.update(repr((pointer,result[:2])).encode())
    composed=[]
    for cpuid,exists,found,signature,lengths,free in product((0x00660f00,0x00b40f00),(False,True),(False,True),(0,0x424f5041),((4096,)*5,(0,0xffffffff,4096,77,4097)),(0,47,48,4119,4120,4168)):
        init=initial(COMPOSED,COMPOSED_CAPACITY,free,exists); hobs=init[GUARD:GUARD+56+(40 if exists else 0)+8]
        f=Fixture(cpuid,hobs,found,0x09f00000,signature,lengths,False,True)
        cpu=ActualServiceCPU(combo,soc,f,init); out=cpu.project_all(); observed.update(cpu.visited & code.keys()); composed.append((f,init,out)); digest.update(repr((f,out[:3],hashlib.sha256(out[3]).hexdigest())).encode())
    # Add dense active-writer fixtures around actual allocation boundaries.
    active_lengths=((1,)*5,(4095,)*5,(4097,)*5,(0xfffff001,)*5,(0,)*5,(0xffffffff,)*5,(0,0xffffffff,4096,77,4097),(0xffffffff,1,0xffffffff,0,0),(1,0,0xffffffff,1,1))
    for lengths,free,copy_status,address in product(active_lengths,(0,47,48,4119,4120,4167,4168,5000),(False,True),(0x09f00000,0x1234567809f00000)):
        init=initial(COMPOSED,COMPOSED_CAPACITY,free); hobs=init[GUARD:GUARD+64]
        f=Fixture(0x00b40f00,hobs,True,address,0x424f5041,lengths,False,copy_status)
        cpu=ActualServiceCPU(combo,soc,f,init); out=cpu.project_all(); observed.update(cpu.visited & code.keys()); composed.append((f,init,out)); digest.update(repr((f,out[:3],hashlib.sha256(out[3]).hexdigest())).encode())
    composed_counts={}
    for _,_,out in composed:
        for kind,size,status,ptr in out[1]:
            key=f'{kind}:{status:#x}'; composed_counts[key]=composed_counts.get(key,0)+1
    with tempfile.TemporaryDirectory(prefix='pei-core-hob-') as tmp:
        for opt in ('-O0','-O2'):
            library=Path(tmp)/('core'+opt+'.so')
            subprocess.run(['gcc',opt,'-std=c11','-Wall','-Wextra','-Werror','-Wconversion','-pedantic','-fsanitize=undefined','-fno-sanitize-recover=undefined','-fPIC','-shared','-I',str(source_root/'include'),'-I',str(ROOT/'include'),str(source_root/'models/pei_core_hob.c'),str(ROOT/'models/apob_hob_build.c'),str(ROOT/'models/apob_writer.c'),'-o',str(library)],check=True)
            lib=c.CDLL(str(library)); create,get=core_models(lib)
            for kind,size,init,expected in cases:
                buf,arena=model_arena(init,DIRECT); status,addr=invoke_core(create,arena,kind,size); need((status,addr,bytes(buf))==expected,'Core CreateHob differs')
            for pointer,init,expected in getters:
                buf,arena=model_arena(init,DIRECT,pointer); out=CoreResult(); need(get(c.byref(arena),c.byref(out)) and (out.status,out.address,bytes(buf))==expected,'Core GetHobList differs')
            small=initial(DIRECT,64,48); buf,arena=model_arena(small,DIRECT); result=CoreResult()
            need(not create(c.byref(arena),4,48,c.byref(result)) and bytes(buf)==small,'host-only bounds guard mismatch')
            for f,init,expected in composed:
                actual=composed_model(lib,f,init); need(actual==expected,'composed Core/SoC writer differs')
    need(observed==set(code),'unvisited Core instruction starts')
    return {'image_sha256':CORE,'soc_image_sha256':SOC,'table_offset':TABLE_OFFSET,'table_sha256':hashlib.sha256(image[TABLE_OFFSET:TABLE_OFFSET+0x88]).hexdigest(),'table_reference_offsets':refs,'table_copy_boundaries_crosschecked':len(callers),'service_slots':{'0x30':GET-BASE,'0x34':CREATE-BASE}, 'ranges':RANGES,'builds':['-O0','-O2'],'create_cases_per_build':len(cases),'get_cases_per_build':len(getters),'composed_cases_per_build':len(composed),'create_status_counts':statuses,'composed_create_status_counts':composed_counts,'host_bounds_cases_per_build':1,'instruction_starts':len(code),'visited_instruction_starts':len(observed),'fixture_projection_sha256':digest.hexdigest(),'scope':'Ordinary bounded synthetic PHIT/HOB memory, get/create service status, returned pointer, exact headers and guarded memory; composed caller projection copies only demonstrated payload fields.'}


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('inventory',type=Path); p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so')); a=p.parse_args(); print(json.dumps(compare(a.inventory,a.llvm_library,Path(__file__).resolve().parents[1]),indent=2))

if __name__=='__main__': main()
