#!/usr/bin/env python3
"""Differential verification of original HOB construction on ordinary memory."""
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
from verify_apob_writer import WriterCPU, RANGES as WRITER_RANGES, fixtures, Input, Result
from verify_rea_apob import BASE, SOC, APOB_HOB
from verify_pmf7 import pinned
from verify_spd_cache_read import ROOT, STACK, STOP, SAVED_REGISTERS, code_ranges, need

RANGES = ((0xace, 0xb88), (0x280, 0x29d), (0xa44, 0xa6d))
FUNCTIONS = {0xace: 0xb06, 0xb06: 0xb38, 0xb38: 0xb88,
             0x280: 0x29d, 0xa44: 0xa6d}
GUID_ENTRY, ALLOC_ENTRY = 0x09bd1766, 0x09bd1798
WRAPPER, ZERO, GET_HOBS = 0x09bd172e, 0x09bd0ee0, 0x09bd16a4
IDT, PEI, TABLE, GET_SERVICE, CREATE_SERVICE = 0x3100, 0x3200, 0x3300, 0x3400, 0x3404
GUID_PTR, RECORD, ALLOCATION_RECORD = 0x3500, 0x5fe8, 0x7000
HOB, PAYLOAD = 0x4000, 0x6000
INITIAL = bytes((i * 83 + 13) % 256 for i in range(80))
GUID = APOB_HOB.bytes_le


class Service(c.Structure):
    _fields_ = [('status', c.c_uint32), ('pointer_present', c.c_bool),
                ('record', c.POINTER(c.c_uint8)), ('capacity', c.c_size_t)]


class BuildResult(c.Structure):
    _fields_ = [('request_type', c.c_uint32), ('request_length', c.c_uint32),
                ('result_offset', c.c_uint32), ('returned_pointer', c.c_bool)]

    def snapshot(self):
        return tuple(getattr(self, name) for name, _ in self._fields_)


class HobOps:
    def configure(self, service_outcomes):
        self.service_outcomes = service_outcomes
        self.requests = []
        self.get_requests = 0
        self.store(IDT - 4, PEI, 4)
        self.store(PEI, TABLE, 4)
        self.store(TABLE + 0x30, GET_SERVICE, 4)
        self.store(TABLE + 0x34, CREATE_SERVICE, 4)
        for address in (RECORD, ALLOCATION_RECORD):
            self.mem[address-8:address+72] = INITIAL

    def step(self):
        end, op, args = self.code[self.pc]
        if op not in ('sidtd', 'sidt', 'jns', 'leave', 'rep') or (op == 'rep' and not args[0].startswith('stos ')):
            return super().step()
        self.visited.add(self.pc)
        self.pc = end
        if op in ('sidtd', 'sidt'):
            # Synthetic descriptor only; no actual system register read.
            address = self.addr(args[0]); self.store(address, 0x7ff, 2); self.store(address+2, IDT, 4)
        elif op == 'jns':
            if not self.s:
                self.pc = int(args[0], 0)
        elif op == 'leave':
            self.r['esp'] = self.r['ebp']; self.r['ebp'] = self.pop()
        else:
            width = 4 if 'dword' in args[0] else 1
            need(not self.df and self.r['ecx'] * width <= 16, 'unexpected synthetic zero span')
            for _ in range(self.r['ecx']):
                self.store(self.r['edi'], self.r['eax'], width)
                self.r['edi'] += width
            self.r['ecx'] = 0

    def service_call(self, target):
        st = self.r['esp']
        if target == GET_SERVICE:
            need(self.load(st, 4) == PEI, 'wrong GetHobList service argument')
            self.store(self.load(st+4, 4), HOB, 4)
            self.r['eax'] = 0x80000007  # wrapper ignores status with initialized output
            self.get_requests += 1
            return True
        if target == CREATE_SERVICE:
            need(self.load(st, 4) == PEI, 'wrong CreateHob service argument')
            kind, size, out = (self.load(st + i, 4) for i in (4, 8, 12))
            need(kind in self.service_outcomes, 'unexpected allocation kind')
            status, present = self.service_outcomes[kind]
            self.requests.append((kind, size, status, present))
            self.store(out, (RECORD if kind == 4 else ALLOCATION_RECORD) if present else 0, 4)
            self.r['eax'] = status
            return True
        if target in (WRAPPER, ZERO, GET_HOBS):
            self.push(self.pc); self.pc = target
            return True
        return False


class DirectCPU(HobOps, WideCPU):
    def __init__(self, code, image, kind, size, address, length, status, present, guid):
        super().__init__(code, image, (0,), None, 0)
        self.configure({kind: (status, present)})
        self.pc = GUID_ENTRY if kind == 4 else ALLOC_ENTRY
        self.r.update(ecx=GUID_PTR, edx=size)
        self.mem[GUID_PTR:GUID_PTR+16] = guid
        for i, value in enumerate((STOP, address & 0xffffffff, address >> 32, length & 0xffffffff, length >> 32)):
            self.store(STACK + 4*i, value, 4)
        self.kind = kind

    def call(self, target):
        need(self.service_call(target), 'unexpected original helper call')

    def project(self):
        for _ in range(300):
            if self.pc == STOP:
                break
            self.step()
        need(self.pc == STOP and self.r['esp'] == STACK+4, 'helper stack mismatch')
        need(all(self.r[k] == v for k, v in SAVED_REGISTERS.items()), 'callee-saved register mismatch')
        need(len(self.requests) == 1, 'wrong CreateHob call count')
        addr = RECORD if self.kind == 4 else ALLOCATION_RECORD
        result = self.r['eax']; kind,size,*_ = self.requests[0]
        return (kind,size,(result-addr) if result else 0,bool(result)), bytes(self.mem[addr-8:addr+72])


class ComposedCPU(HobOps, WriterCPU):
    def __init__(self, code, image, fixture, outcomes):
        super().__init__(code, image, fixture, 0)
        self.configure(outcomes)

    def call(self, target):
        if target == GET_HOBS:
            self.events.append(3)
        if self.service_call(target):
            return
        st = self.r['esp']
        if target == GUID_ENTRY:
            need((self.r['ecx'], self.r['edx']) == (0x09bd9a60,4096), 'wrong writer GUID args')
            self.events.append(14)
        elif target == ALLOC_ENTRY:
            need(self.load(st+12, 4)==0, 'wrong allocation high word')
            self.allocation = (self.load(st,8), self.load(st+8,4)); self.events.append(18)
        else:
            return super().call(target)
        self.push(self.pc); self.pc=target


def model_calls(lib):
    guid=lib.apob_build_guid_hob_model; guid.argtypes=[c.POINTER(Service),c.POINTER(c.c_uint8),c.c_uint32,c.POINTER(BuildResult)]; guid.restype=c.c_bool
    alloc=lib.apob_build_allocation_hob_model; alloc.argtypes=[c.POINTER(Service),c.c_uint64,c.c_uint64,c.POINTER(BuildResult)]; alloc.restype=c.c_bool
    writer=lib.apob_writer_model; writer.argtypes=[c.POINTER(Input),c.POINTER(Result)]; writer.restype=c.c_bool
    return guid,alloc,writer


def build_model(fn, kind, size, address, length, status, present, guid):
    buf=(c.c_uint8*len(INITIAL)).from_buffer_copy(INITIAL); body=c.cast(c.byref(buf,8),c.POINTER(c.c_uint8)); service=Service(status,present,body,64)
    result=BuildResult(); args=((c.c_uint8*16).from_buffer_copy(guid),size) if kind==4 else (address,length)
    need(fn(c.byref(service),*args,c.byref(result)), 'valid host fixture rejected')
    return result.snapshot(), bytes(buf)


def compare(path, llvm):
    image=pinned(path,SOC); ranges=RANGES; code=code_ranges(path,image,BASE,ranges); check_llvm(code,image,llvm,BASE)
    combined=dict(code); combined.update(code_ranges(path,image,BASE,WRITER_RANGES))
    vals=(0,1,0xfff,0x1000,0xffffffff,0x100000001,0xffffffffffffffff)
    statuses=(0,1,0x7fffffff,0x80000000,0x80000009,0xffffffff)
    cases=[(4,size,0,0,status,present,guid) for size,status,present,guid in product((0,1,24,4096,65512,0xffffffff),statuses,(False,True),(GUID,bytes(range(16))))]
    cases += [(2,0,address,length,status,present,GUID) for address,length,status,present in product(vals,vals,statuses,(False,True))]
    # Stable deterministic fixtures using actual writer's accepted and rejected paths.
    selected=[f for f in fixtures() if f.cpuid==0x00b40f00 and f.found and f.signature==0x424f5041 and f.lengths[:3] in ((4096,4096,4096),(0,0xffffffff,4096),(0,0,0))]
    # Select empty-list and matched-list cases without redundant wrong GUID rows.
    selected=[f for f in selected if len(f.hobs) in (8,48)]
    observed=set(); direct=[]; composed=[]; digest=hashlib.sha256()
    for case in cases:
        cpu=DirectCPU(code,image,*case); out=cpu.project(); observed.update(cpu.visited); direct.append(out); digest.update(repr((case,out)).encode())
    for f,present,warning in product(selected,(False,True),(False,True)):
        outcomes={4:(1 if warning else (0 if f.available else 0x80000009),f.available),2:(1 if warning else 0,present)}
        cpu=ComposedCPU(combined,image,f,outcomes); project_result=cpu.project(); observed.update(cpu.visited & code.keys()); blocks=tuple(bytes(cpu.mem[a-8:a+72]) for a in (RECORD,ALLOCATION_RECORD)); composed.append((f,outcomes,project_result,cpu.requests,blocks,cpu.get_requests)); digest.update(repr(composed[-1]).encode())
    with tempfile.TemporaryDirectory(prefix='hob-build-') as tmp:
        for opt in ('-O0','-O2'):
            library=Path(tmp)/('hob'+opt+'.so')
            subprocess.run(['gcc',opt,'-std=c11','-Wall','-Wextra','-Werror','-Wconversion','-pedantic','-fsanitize=undefined','-fno-sanitize-recover=undefined','-fPIC','-shared','-I',str(ROOT/'include'),str(ROOT/'models/apob_hob_build.c'),str(ROOT/'models/apob_writer.c'),'-o',str(library)],check=True)
            lib=c.CDLL(str(library)); guid,alloc,writer=model_calls(lib)
            for case,expected in zip(cases,direct):
                need(build_model(guid if case[0]==4 else alloc,*case)==expected,'direct HOB builder differs')
            for f,outcomes,expected,requests,blocks,get_requests in composed:
                hh=(c.c_uint8*len(f.hobs)).from_buffer_copy(f.hobs); inp=Input(f.cpuid,hh,len(hh),f.address,f.signature,(c.c_uint32*5)(*f.lengths),f.found,f.available,f.copy_nonzero); result=Result()
                need(writer(c.byref(inp),c.byref(result)) and result.project()==expected,'writer projection differs')
                model_requests=[]; model_blocks=[INITIAL,INITIAL]
                for kind,event,fn,idx in ((4,14,guid,0),(2,18,alloc,1)):
                    if event not in result.events[:result.event_count]: continue
                    status,present=outcomes[kind]; req,body=build_model(fn,kind,4096,result.allocation_address,result.allocation_length,status,present,GUID)
                    model_requests.append((*req[:2],status,present)); model_blocks[idx]=body
                need(model_requests==requests and tuple(model_blocks)==blocks and get_requests==int(3 in result.events[:result.event_count]),'composed record differs')
    need(len(composed)>0,'empty composition')
    return {'image_sha256':SOC,'ranges':RANGES,'builds':['-O0','-O2'],'direct_cases_per_build':len(cases),'composed_cases_per_build':len(composed),'instruction_starts':len(code),'visited_instruction_starts':len(observed),'unvisited_rvas':sorted(p-BASE for p in code.keys()-observed),'fixture_projection_sha256':digest.hexdigest(),'scope':'Synthetic PEI service table and descriptor, exact HOB requests, selected record bytes and canaries; no real physical memory, native allocator or full payload copy.'}


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('inventory',type=Path); p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so')); a=p.parse_args(); print(json.dumps(compare(a.inventory/'local-only/pe'/f'{SOC}.efi',a.llvm_library),indent=2))

if __name__=='__main__': main()
