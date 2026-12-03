#!/usr/bin/env python3
"""Verify ordinary APOB GUID lookup and record selection with pinned native instructions."""
import argparse
import ctypes as c
import hashlib,json,struct,subprocess,tempfile
from itertools import product
from pathlib import Path
from verify_amd_soc_heap import (HeapCPU,SOC,BASE,CORE,CORE_BASE,GET,GET_LIST,SCAN,SEARCH,EQUAL,
                                    ARENA,GUARD,SYN_STACK,make_arena,model_arena,Arena,state_fixture)
from verify_pei_core_guid import guid_hob
from verify_pei_core_allocation import hob
from verify_amd_memory_map_source import APOB_HOB
from verify_spd_cache_read import ROOT,code_ranges,need
from verify_pmf7 import pinned
from verify_apob_memory_map import check_llvm
FIND,ENUM,SELECT=0x09bd1e07,0x09bd1e40,0x09bd2011
LOG,DIAG=0x09bd6169,0x09bd614a
FUNCTIONS={x-BASE:y-BASE for x,y in ((SELECT,0x09bd20e4),(ENUM,SELECT),(FIND,ENUM),
    (GET_LIST,SCAN),(SCAN,SEARCH),(SEARCH,0x09bd172e),(EQUAL,0x09bd1676))}
RANGES=tuple(FUNCTIONS.items());CORE_FUNCTIONS={GET-CORE_BASE:0x09b04327-CORE_BASE}
CORE_RANGES=tuple(CORE_FUNCTIONS.items())
GUID=APOB_HOB.bytes_le
BLOB=ARENA+0x3000
OUTCOUNT,OUTARRAY,OUT=0x3800,0x3900,0x3a00
MAX=16
INITIAL=0xa5a5a5a5
SIG=0x424f5041

class Trace(c.Structure):
    _fields_=[('event_count',c.c_uint32),('events',c.c_uint32*272),('hob_calls',c.c_uint32),
              ('global_written',c.c_bool),('global_value',c.c_uint32)]
    def snapshot(self):
        return tuple(self.events[:self.event_count]),self.hob_calls,self.global_written,self.global_value
class Blob(c.Structure):
    _fields_=[('bytes',c.POINTER(c.c_uint8)),('capacity',c.c_size_t),('address',c.c_uint32)]
class CPU(HeapCPU):
    def __init__(self,code,soc,core,state,arena):
        super().__init__(code,soc,core,state,arena)
        self.mem[SYN_STACK-0x1000:SYN_STACK-0x200]=bytes((i*29+7)%256 for i in range(0xe00))
        self.events=[];self.global_written=False;self.global_value=0
        for address,size in ((OUTCOUNT,4),(OUTARRAY,4*MAX),(OUT,4)):
            self.mem[address-8:address+size+8]=bytes([0xa5])*(size+16)
    def call(self,target):
        if target==LOG:
            sp=self.r['esp']
            need(self.load(sp,4)==0x80000000 and self.load(sp+4,4)==0,'unexpected log args')
            self.events.append(self.load(sp+8,4));self.r['eax']=0xfedcba98
        elif target==DIAG:
            self.events.append(self.r['ecx']);self.r['eax']=0x2468ace0
        elif target in (FIND,ENUM,SELECT,EQUAL,SEARCH,SCAN,GET_LIST):
            self.push(self.pc);self.pc=target
        else:
            super().call(target)
    def step(self):
        if self.pc in (0x09bd1fd9,0x09bd1ffc):
            self.visited.add(self.pc);self.global_written=True;self.global_value=self.r['esi']
            self.pc=self.code[self.pc][0]
        else:
            super().step()
    def trace(self):
        return tuple(self.events),self.gets,self.global_written,self.global_value
    def checked_out(self,address,size):
        need(self.mem[address-8:address]==bytes([0xa5])*8 and
             self.mem[address+size:address+size+8]==bytes([0xa5])*8,'output canary changed')
    def find(self,present):
        status=self.run(FIND,(),{'ecx':OUT if present else 0})
        self.checked_out(OUT,4)
        return status,self.load(OUT,4),self.trace()
    def enum(self,group,kind):
        status=self.run(ENUM,(0x11223344,OUTCOUNT,OUTARRAY),{'ecx':group,'edx':kind})
        self.checked_out(OUTCOUNT,4);self.checked_out(OUTARRAY,4*MAX)
        return status,self.load(OUTCOUNT,4),tuple(self.load(OUTARRAY+4*i,4) for i in range(MAX)),self.trace()
    def select(self,group,kind,instance):
        status=self.run(SELECT,(instance,0x11223344,OUT),{'ecx':group,'edx':kind})
        self.checked_out(OUT,4)
        return status,self.load(OUT,4),self.trace()

def apob_record(group,kind,instance,length=24):
    return struct.pack('<IIII',group,kind,instance,length)+bytes((i*31+7)%256 for i in range(length-16))
def blob_fixture(records,signature=SIG,version=5,total_override=None,start=16):
    body=b''.join(apob_record(*r) for r in records)
    raw=struct.pack('<IIII',signature,version,16+len(body) if total_override is None else total_override,start)+body
    return raw
def apob_hob(valid=1,guid=GUID,address=BLOB):
    h=bytearray(guid_hob(guid,40,1))
    struct.pack_into('<B3xIQ',h,24,valid,0x1000,address)
    return bytes(h)
def arena_fixture(rows,blob):
    arena=bytearray(make_arena(rows,96,0x6000));off=GUARD+BLOB-ARENA
    arena[off:off+len(blob)]=blob;return bytes(arena)

def compare(inv,llvm):
    socpath=inv/'local-only/pe'/f'{SOC}.efi';corepath=inv/'local-only/pe'/f'{CORE}.efi'
    soc=pinned(socpath,SOC);core=pinned(corepath,CORE)
    need(soc[0x09bd9a60-BASE:0x09bd9a70-BASE]==GUID,'wrong APOB HOB GUID')
    sc=code_ranges(socpath,soc,BASE,RANGES);check_llvm(sc,soc,llvm,BASE)
    cc=code_ranges(corepath,core,CORE_BASE,CORE_RANGES);check_llvm(cc,core,llvm,CORE_BASE)
    code={**sc,**cc};state=state_fixture();visited=set();digest=hashlib.sha256()
    counts={'hob_get':0,'enumerate':0,'select':0};statuses={'enumerate':{},'select':{}}
    rows_list=((),(apob_hob(guid=bytes(16)),),(apob_hob(0),),(apob_hob(1),),
        (hob(3,48),apob_hob(0),apob_hob(1)),(apob_hob(7),hob(0xfffe,24)))
    blobs=(
        blob_fixture(()),blob_fixture(((3,3,0),)),blob_fixture(((3,3,0),(3,3,0,32))),
        blob_fixture(((3,3,1),(3,3,2),(3,4,0),(9,3,0),(3,3,0,32))),
        blob_fixture(((9,3,0),(3,4,0))),blob_fixture(((3,3,0),),signature=0),
        blob_fixture(((3,3,0),),version=4),blob_fixture(((3,3,0),),total_override=0),
        blob_fixture(((3,3,0),),total_override=0xffffffff),blob_fixture(((3,3,0),),start=32+8),
        blob_fixture(((3,3,1),),version=0xffffffff))
    with tempfile.TemporaryDirectory(prefix='apob-query-') as tmp:
        models=[]
        for opt in ('-O0','-O2'):
            lib=Path(tmp)/('query'+opt+'.so')
            subprocess.run(['gcc',opt,'-std=c11','-Wall','-Wextra','-Werror','-Wconversion','-pedantic',
                '-fsanitize=undefined','-fno-sanitize-recover=undefined','-shared','-fPIC','-I',str(ROOT/'include'),
                str(ROOT/'models/amd_soc_apob_query.c'),str(ROOT/'models/pei_core_guid.c'),'-o',str(lib)],check=True)
            l=c.CDLL(str(lib));get=l.amd_soc_apob_hob_get_model;get.argtypes=[c.POINTER(Arena),c.POINTER(c.c_uint32),c.POINTER(c.c_uint32),c.POINTER(Trace)];get.restype=c.c_bool
            enum=l.amd_soc_apob_enumerate_model;enum.argtypes=[c.POINTER(Arena),c.POINTER(Blob),c.c_uint32,c.c_uint32,c.POINTER(c.c_uint32),c.c_size_t,c.POINTER(c.c_uint32),c.POINTER(c.c_uint32),c.POINTER(Trace)];enum.restype=c.c_bool
            select=l.amd_soc_apob_select_model;select.argtypes=[c.POINTER(Arena),c.POINTER(Blob),c.c_uint32,c.c_uint32,c.c_uint32,c.POINTER(c.c_uint32),c.POINTER(c.c_uint32),c.POINTER(Trace)];select.restype=c.c_bool
            models.append((get,enum,select))
        for rows,present in product(rows_list,(False,True)):
            arena=arena_fixture(rows,blobs[0])
            cpu=CPU(code,soc,core,state,arena);expected=cpu.find(present)
            need(cpu.arena_bytes()==arena and cpu.state_bytes()==state,'lookup modified arena/state')
            visited.update(cpu.visited);counts['hob_get']+=1
            for get,_,_ in models:
                ab,a=model_arena(arena,ARENA);out=c.c_uint32(INITIAL);status=c.c_uint32();t=Trace()
                need(get(c.byref(a),c.byref(out) if present else None,c.byref(status),c.byref(t)) and
                     (status.value,out.value,t.snapshot())==expected and bytes(ab)==arena,'HOB pointer differs')
            digest.update(repr((present,expected,hashlib.sha256(arena).hexdigest())).encode())
        for rows,raw,(group,kind) in product(rows_list,blobs,((3,3),(3,4),(9,3),(0,0))):
            arena=arena_fixture(rows,raw);cpu=CPU(code,soc,core,state,arena);expected=cpu.enum(group,kind)
            need(cpu.arena_bytes()==arena and cpu.state_bytes()==state,'enumeration modified input')
            visited.update(cpu.visited);counts['enumerate']+=1
            k=hex(expected[0]);statuses['enumerate'][k]=statuses['enumerate'].get(k,0)+1
            for _,enum,_ in models:
                ab,a=model_arena(arena,ARENA);bb=(c.c_uint8*len(raw)).from_buffer_copy(raw);blob=Blob(bb,len(raw),BLOB)
                out=(c.c_uint32*MAX)(*([INITIAL]*MAX));count=c.c_uint32(INITIAL);status=c.c_uint32();t=Trace()
                need(enum(c.byref(a),c.byref(blob),group,kind,out,MAX,c.byref(count),c.byref(status),c.byref(t)) and
                     (status.value,count.value,tuple(out),t.snapshot())==expected and bytes(ab)==arena and bytes(bb)==raw,
                     'enumeration differs '+repr((group,kind,expected,t.snapshot())))
            digest.update(repr((group,kind,expected,hashlib.sha256(arena).hexdigest())).encode())
            for instance in (0,1,2,0xffffffff):
                cpu=CPU(code,soc,core,state,arena);expected=cpu.select(group,kind,instance)
                need(cpu.arena_bytes()==arena and cpu.state_bytes()==state,'unique selection modified input')
                visited.update(cpu.visited);counts['select']+=1
                k=hex(expected[0]);statuses['select'][k]=statuses['select'].get(k,0)+1
                for _,_,select in models:
                    ab,a=model_arena(arena,ARENA);bb=(c.c_uint8*len(raw)).from_buffer_copy(raw);blob=Blob(bb,len(raw),BLOB)
                    out=c.c_uint32(INITIAL);status=c.c_uint32();t=Trace()
                    need(select(c.byref(a),c.byref(blob),group,kind,instance,c.byref(out),c.byref(status),c.byref(t)) and
                         (status.value,out.value,t.snapshot())==expected and bytes(ab)==arena and bytes(bb)==raw,
                         'unique selection differs '+repr((group,kind,instance,expected,t.snapshot())))
                digest.update(repr((group,kind,instance,expected)).encode())
        for _,enum,select in models:
            raw=bytearray(blobs[2]);struct.pack_into('<I',raw,28,0)
            arena=arena_fixture((apob_hob(),),raw);ab,a=model_arena(arena,ARENA)
            bb=(c.c_uint8*len(raw)).from_buffer_copy(raw);blob=Blob(bb,len(raw),BLOB)
            out=(c.c_uint32*MAX)(*([INITIAL]*MAX));count=c.c_uint32(INITIAL);status=c.c_uint32();t=Trace()
            need(not enum(c.byref(a),c.byref(blob),3,3,out,MAX,c.byref(count),c.byref(status),c.byref(t)) and
                 tuple(out)==(INITIAL,)*MAX and count.value==INITIAL and bytes(ab)==arena,'zero stride host guard')
            raw=blobs[2];bb=(c.c_uint8*len(raw)).from_buffer_copy(raw);blob=Blob(bb,len(raw),BLOB)
            need(not enum(c.byref(a),c.byref(blob),3,3,out,1,c.byref(count),c.byref(status),c.byref(t)) and
                 tuple(out)==(INITIAL,)*MAX and count.value==INITIAL,'array capacity guard')
    return {'image_sha256':SOC,'core_image_sha256':CORE,'ranges':RANGES,'core_ranges':CORE_RANGES,
        'builds':['-O0','-O2'],'cases_per_build':counts,'status_counts_per_build':statuses,
        'host_bounds_cases_per_build':2,'soc_instruction_starts':len(sc),'core_instruction_starts':len(cc),
        'instruction_starts':len(code),'visited_instruction_starts':len(visited),
        'unvisited_soc_rvas':sorted(x-BASE for x in set(sc)-visited),
        'unvisited_core_rvas':sorted(x-CORE_BASE for x in set(cc)-visited),
        'fixture_projection_sha256':digest.hexdigest(),
        'scope':'Ordinary HOB lookup and APOB forward record enumeration/unique instance selection on bounded synthetic blob; actual GetHobList; diagnostic/log invocation boundary only, no hardware.'}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('inventory',type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'));a=p.parse_args()
    print(json.dumps(compare(a.inventory,a.llvm_library),indent=2))
if __name__=='__main__':main()
