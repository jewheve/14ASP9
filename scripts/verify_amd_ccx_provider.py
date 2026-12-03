#!/usr/bin/env python3
"""Compare bounded CCX LocatePpi consumers to the original IA-32 instructions."""
import argparse
import ctypes as c
import hashlib
from itertools import product
import json
from pathlib import Path
import subprocess
import tempfile
from test_spd_read import CPU as BasicCPU
from verify_amd_map_builder import WideCPU
from verify_amd_soc_sci2_full import provider_references
from verify_apob_memory_map import check_llvm
from verify_pmf7 import pinned
from verify_spd_cache_read import ROOT, code_ranges, need

CCX = 'a14e60ca9802c59d18fce0abcbcfc4c9060954e286c8943dd54bba1092a9a351'
BASE = 0x09c04fe0
ACC, ACC_END = 0x09c05984, 0x09c059b5
PAIR, PAIR_END, FAIL = 0x09c070cf, 0x09c07109, 0x09c07268
RANGES = tuple((a-BASE,b-BASE) for a,b in ((ACC,ACC_END),(PAIR,PAIR_END)))
GUID, OTHER = 0x09c0c630, 0x09c0c730
FRAME, CONTEXT, SERVICES, LOCATE = 0x5000,0x3100,0x3500,0x3600
INITIAL, SECOND, SAVED = 0xaabbccdd,0x11223344,0x98765432
DIAG = 0x09c076f1
STATUSES = (0,1,7,0x7fffffff,0x80000002,0x8000000e,0xffffffff)

class Reply(c.Structure):
    _fields_ = [('status',c.c_uint32),('interface_value',c.c_uint32),('output_written',c.c_bool)]

class Result(c.Structure):
    _fields_ = [(n,c.c_uint32) for n in ('status','accumulated','saved_accumulated','first','second','calls')]+[
        ('diagnostic',c.c_bool),('error_exit',c.c_bool)]
    def snapshot(self):
        return tuple(getattr(self,n) for n,_ in self._fields_)

class CPU(WideCPU):
    def __init__(self,code,image,entry,accum,replies):
        BasicCPU.__init__(self,code,0,None)
        self.image=image;self.pc=entry;self.df=False;self.visited=set()
        self.r.update(esp=FRAME,ebx=CONTEXT if entry==ACC else 0,esi=accum if entry==ACC else CONTEXT)
        self.replies=replies;self.calls=0;self.diagnostics=0;self.entry=entry
        self.store(CONTEXT,SERVICES,4);self.store(SERVICES+0x20,LOCATE,4)
        self.store(FRAME+0x28,SAVED,4)
        self.store(FRAME+0x78 if entry==ACC else FRAME+0x38,INITIAL,4)
        self.store(FRAME+0x4c,SECOND,4)
    def load(self,address,size):
        if BASE<=address<=BASE+len(self.image)-size:
            return int.from_bytes(self.image[address-BASE:address-BASE+size],'little')
        return BasicCPU.load(self,address,size)
    def call(self,target):
        if target==DIAG:
            need(self.entry==ACC and self.r['ecx']==0x30930286,'wrong diagnostic call')
            self.diagnostics+=1
            return
        need(target==LOCATE and self.calls<len(self.replies),'unexpected lookup call')
        args=tuple(self.load(self.r['esp']+4*i,4) for i in range(5))
        expect=(CONTEXT,GUID if self.calls==0 else OTHER,0,0,
                FRAME+(0x78 if self.entry==ACC else 0x38 if self.calls==0 else 0x4c))
        need(args==expect,'incorrect lookup arguments')
        reply=self.replies[self.calls];self.calls+=1
        if reply.output_written:
            self.store(args[4],reply.interface_value,4)
        self.r['eax']=reply.status
    def projection(self):
        for _ in range(100):
            if self.pc in (ACC_END,PAIR_END,FAIL):
                break
            self.step()
        else:
            raise ValueError('slice budget exceeded')
        need(self.r['esp']==FRAME,'stack mismatch')
        if self.entry==ACC:
            return (self.r['edi'],self.r['esi'],self.load(FRAME+0x28,4),
                    self.load(FRAME+0x78,4),0,self.calls,bool(self.diagnostics),False)
        return (self.r['eax'],0,0,self.load(FRAME+0x38,4),self.load(FRAME+0x4c,4),
                self.calls,False,self.pc==FAIL)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('inventory',type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'))
    p.add_argument('--source-root',type=Path,default=ROOT);a=p.parse_args()
    path=a.inventory/'local-only/pe'/f'{CCX}.efi';image=pinned(path,CCX)
    code=code_ranges(path,image,BASE,RANGES);check_llvm(code,image,a.llvm_library,BASE)
    refs=provider_references(a.inventory,a.llvm_library)
    need(image[GUID-BASE:GUID-BASE+16]==bytes.fromhex('ff3bcf6e3694e349b33374dfcac7b904'),'wrong first GUID')
    need(image[OTHER-BASE:OTHER-BASE+16]!=image[GUID-BASE:GUID-BASE+16],'wrong adjacent GUID')
    cases=[(ACC,s,(Reply(r,0x3640,w),)) for s,r,w in product(STATUSES,STATUSES,(False,True))]
    cases += [(PAIR,0,(Reply(r,0x3640,w),Reply(t,0x3680,v))) for r,t,w,v in product(STATUSES,STATUSES,(False,True),(False,True))]
    visited=set();digest=hashlib.sha256();counts={}
    with tempfile.TemporaryDirectory(prefix='ccx-provider-') as tmp:
        for opt in ('-O0','-O2'):
            lib=Path(tmp)/(opt+'.so')
            subprocess.run(['gcc',opt,'-std=c11','-Wall','-Wextra','-Werror','-Wconversion','-pedantic',
                '-fsanitize=undefined','-fno-sanitize-recover=undefined','-shared','-fPIC','-I',str(a.source_root/'include'),
                str(a.source_root/'models/amd_ccx_provider.c'),'-o',str(lib)],check=True)
            dll=c.CDLL(str(lib));acc=dll.amd_ccx_accumulate_lookup_model;pair=dll.amd_ccx_pair_lookup_model
            acc.argtypes=[c.c_uint32,c.c_uint32,c.c_uint32,c.POINTER(Reply),c.POINTER(Result)]
            pair.argtypes=[c.c_uint32,c.c_uint32,c.POINTER(Reply),c.POINTER(Reply),c.POINTER(Result)]
            acc.restype=pair.restype=c.c_bool
            for entry,s,replies in cases:
                cpu=CPU(code,image,entry,s,replies);expected=cpu.projection();out=Result()
                ok=acc(s,SAVED,INITIAL,c.byref(replies[0]),c.byref(out)) if entry==ACC else pair(INITIAL,SECOND,c.byref(replies[0]),c.byref(replies[1]),c.byref(out))
                need(ok and out.snapshot()==expected,'CCX lookup projection mismatch')
                visited.update(cpu.visited);digest.update(json.dumps(expected).encode())
                counts[str(entry-BASE)]=counts.get(str(entry-BASE),0)+1
            need(not acc(0,0,0,None,c.byref(Result())) and not pair(0,0,None,None,c.byref(Result())),'missing host guard')
    need(visited==set(code),'unvisited CCX starts')
    print(json.dumps({'image_sha256':CCX,'ranges':RANGES,'builds':['-O0','-O2'],
        'cases_per_build':len(cases),'accumulator_cases_per_build':98,'paired_cases_per_build':196,
        'host_guard_cases_per_build':2,'instruction_starts':len(code),'visited_instruction_starts':len(visited),
        'fixture_projection_sha256':digest.hexdigest(),'references':refs,
        'scope':'Two ordinary CCX lookup/status slices with synthetic replies; no provider implementation or later hardware operations.'},indent=2))
if __name__=='__main__':main()
