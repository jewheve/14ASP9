#!/usr/bin/env python3
"""Original LocatePpi leaf and its CCX callers in bounded synthetic memory."""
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
from verify_amd_map_builder import WideCPU
import verify_amd_ccx_provider as ccx
from verify_apob_memory_map import check_llvm
from verify_pei_core_hob import CORE,BASE,TABLE_OFFSET
from verify_pmf7 import pinned
from verify_spd_cache_read import ROOT,code_ranges,need

LEAF,END=0x09b04665,0x09b046ef
RANGES=((LEAF-BASE,END-BASE),)
CTX,TABLE,LIST=ccx.CONTEXT,ccx.SERVICES,0x3900
DESC,GUIDS,QUERY=0x4000,0x6000,0x6400
FRAME,STOP=ccx.FRAME,0x7e00
OUT_D,OUT_I=0x6500,0x6504
D_SENT,I_SENT=0x1a2b3c4d,0x5e6f7081
KEY=bytes.fromhex('ff3bcf6e3694e349b33374dfcac7b904')
NOT_FOUND=0x8000000e

class Row(c.Structure):
    _fields_=[('guid',c.c_uint8*16),('descriptor',c.c_uint32),('interface_value',c.c_uint32)]

def fixtures():
    bad=[bytes(x^1 if i==j else x for i,x in enumerate(KEY)) for j in (0,4,8,12)]
    return [(),(KEY,),tuple(bad),(*bad,KEY),(KEY,*bad,KEY), (KEY,KEY,KEY),
            (*bad,KEY,*bad,KEY), (bad[0],KEY,bad[1],KEY,bad[2],KEY,bad[3])]

def rows_for(guids,mode):
    rows=(Row*len(guids))()
    for i,g in enumerate(guids):
        rows[i].guid[:]=g;rows[i].descriptor=DESC+0x20*i
        rows[i].interface_value=(0 if mode==0 else 0x7000+4*i if mode==1 else 0xffffffff)
    return rows

def setup(cpu,rows):
    cpu.store(CTX,TABLE,4);cpu.store(CTX+4,len(rows),4);cpu.store(CTX+0x10,LIST,4)
    cpu.store(TABLE+0x20,LEAF,4)
    for i,row in enumerate(rows):
        cpu.store(LIST+4*i,row.descriptor,4)
        cpu.store(row.descriptor,0x10,4)
        cpu.store(row.descriptor+4,GUIDS+0x20*i,4)
        cpu.store(row.descriptor+8,row.interface_value,4)
        cpu.mem[GUIDS+0x20*i:GUIDS+0x20*i+16]=bytes(row.guid)

class Direct(WideCPU):
    def __init__(self,code,core,rows,query,instance,mode):
        BasicCPU.__init__(self,code,0,None)
        self.image=core;self.pc=LEAF;self.df=False;self.visited=set()
        self.r.update(esp=FRAME,ebx=0x1234,ebp=0x2345,esi=0x3456,edi=0x4567,ecx=0x5678)
        self.saved={k:self.r[k] for k in ('ebx','ebp','esi','edi')}
        setup(self,rows)
        self.mem[QUERY:QUERY+16]=query
        self.store(OUT_D,D_SENT,4);self.store(OUT_I,I_SENT,4)
        d,i=addresses(mode)
        for j,v in enumerate((STOP,CTX,QUERY,instance,d,i)):
            self.store(FRAME+4*j,v,4)
        self.original=bytes(self.mem[CTX:FRAME-0x100])+bytes(self.mem[GUIDS:OUT_D])
    def load(self,address,size):
        if BASE<=address<=BASE+len(self.image)-size:
            return int.from_bytes(self.image[address-BASE:address-BASE+size],'little')
        return BasicCPU.load(self,address,size)
    def call(self,target):
        raise ValueError('unexpected call in leaf')
    def result(self):
        for _ in range(10000):
            if self.pc==STOP:break
            self.step()
        else:raise ValueError('leaf step budget exceeded')
        need(self.r['esp']==FRAME+4 and all(self.r[k]==v for k,v in self.saved.items()),'ABI mismatch')
        need(self.original==bytes(self.mem[CTX:FRAME-0x100])+bytes(self.mem[GUIDS:OUT_D]),'unexpected descriptor mutation')
        return (self.r['eax'],self.load(OUT_D,4),self.load(OUT_I,4))

def addresses(mode):
    return ((0,0),(OUT_D,0),(0,OUT_I),(OUT_D,OUT_I),(OUT_D,OUT_D))[mode]

class Composed(ccx.CPU):
    def __init__(self,code,ccx_image,core,rows,entry,accum):
        super().__init__(code,ccx_image,entry,accum,())
        self.core=core;setup(self,rows)
    def load(self,address,size):
        if BASE<=address<=BASE+len(self.core)-size:
            return int.from_bytes(self.core[address-BASE:address-BASE+size],'little')
        return super().load(address,size)
    def projection(self):
        for _ in range(10000):
            if self.pc in (ccx.ACC_END,ccx.PAIR_END,ccx.FAIL):break
            self.step()
        else:raise ValueError('composed step budget exceeded')
        need(self.r['esp']==FRAME,'composed stack mismatch')
        if self.entry==ccx.ACC:
            return (self.r['edi'],self.r['esi'],self.load(FRAME+0x28,4),self.load(FRAME+0x78,4),0,self.calls,bool(self.diagnostics),False)
        return (self.r['eax'],0,0,self.load(FRAME+0x38,4),self.load(FRAME+0x4c,4),self.calls,False,self.pc==ccx.FAIL)
    def call(self,target):
        if target==LEAF:
            args=tuple(self.load(self.r['esp']+4*i,4) for i in range(5))
            expect=(CTX,ccx.GUID if self.calls==0 else ccx.OTHER,0,0,
                    FRAME+(0x78 if self.entry==ccx.ACC else 0x38 if self.calls==0 else 0x4c))
            need(args==expect,'composed argument mismatch')
            self.calls+=1;self.push(self.pc);self.pc=target
        else:super().call(target)

def host_lookup(f,rows,query,instance,mode):
    q=(c.c_uint8*16).from_buffer_copy(query);d=c.c_uint32(D_SENT);i=c.c_uint32(I_SENT);s=c.c_uint32(0xa5)
    da,ia=addresses(mode)
    need(f(rows,len(rows),q,instance,c.byref(d) if da else None,
           c.byref(d if ia==OUT_D else i) if ia else None,c.byref(s)),'host lookup rejected fixture')
    return s.value,d.value,i.value

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('inventory',type=Path)
    p.add_argument('--source-root',type=Path,default=ROOT)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'));a=p.parse_args()
    corepath=a.inventory/'local-only/pe'/f'{CORE}.efi';core=pinned(corepath,CORE)
    ccxpath=a.inventory/'local-only/pe'/f'{ccx.CCX}.efi';ccx_image=pinned(ccxpath,ccx.CCX)
    need(core[TABLE_OFFSET:TABLE_OFFSET+8]==b'PEI SERV' and
         struct.unpack_from('<I',core,TABLE_OFFSET+0x20)[0]==LEAF,'service slot identity mismatch')
    direct=code_ranges(corepath,core,BASE,RANGES);check_llvm(direct,core,a.llvm_library,BASE)
    caller=code_ranges(ccxpath,ccx_image,ccx.BASE,ccx.RANGES);check_llvm(caller,ccx_image,a.llvm_library,ccx.BASE)
    code={**direct,**caller};other=ccx_image[ccx.OTHER-ccx.BASE:ccx.OTHER-ccx.BASE+16]
    false_keys=[bytes(x^1 if i==j else x for i,x in enumerate(KEY)) for j in range(16)]
    schedules=fixtures()+[(v,KEY) for v in false_keys]+[(v,) for v in false_keys]
    direct_cases=[(g,m,q,n,o) for g,m,q,n,o in product(schedules,range(3),(KEY,other),(0,1,2,3,0xffffffff),range(5))]
    compound_cases=[(g,m,entry,acc) for g,m,entry,acc in product(
        ((),(KEY,),(other,),(KEY,other),(other,KEY),(KEY,KEY,other),(other,other,KEY),(false_keys[0],KEY,other)),
        range(3),(ccx.ACC,ccx.PAIR),(0,1,NOT_FOUND,0xffffffff))]
    visited=set();digest=hashlib.sha256()
    with tempfile.TemporaryDirectory(prefix='pei-ppi-') as tmp:
        for opt in ('-O0','-O2'):
            lib=Path(tmp)/(opt+'.so')
            subprocess.run(['gcc',opt,'-std=c11','-Wall','-Wextra','-Werror','-Wconversion','-pedantic',
                '-fsanitize=undefined','-fno-sanitize-recover=undefined','-shared','-fPIC',
                '-I',str(a.source_root/'include'),'-I',str(ROOT/'include'),str(a.source_root/'models/pei_core_ppi.c'),
                str(ROOT/'models/amd_ccx_provider.c'),'-o',str(lib)],check=True)
            dll=c.CDLL(str(lib));f=dll.pei_core_locate_ppi_model
            f.argtypes=[c.POINTER(Row),c.c_size_t,c.POINTER(c.c_uint8),c.c_uint32,c.POINTER(c.c_uint32),c.POINTER(c.c_uint32),c.POINTER(c.c_uint32)]
            f.restype=c.c_bool
            acc=dll.amd_ccx_accumulate_lookup_model;pair=dll.amd_ccx_pair_lookup_model
            acc.argtypes=[c.c_uint32,c.c_uint32,c.c_uint32,c.POINTER(ccx.Reply),c.POINTER(ccx.Result)]
            pair.argtypes=[c.c_uint32,c.c_uint32,c.POINTER(ccx.Reply),c.POINTER(ccx.Reply),c.POINTER(ccx.Result)]
            acc.restype=pair.restype=c.c_bool
            for guids,mode,q,n,outmode in direct_cases:
                rows=rows_for(guids,mode);cpu=Direct(direct,core,rows,q,n,outmode);expected=cpu.result()
                need(host_lookup(f,rows,q,n,outmode)==expected,'native LocatePpi mismatch')
                visited.update(cpu.visited);digest.update(json.dumps(expected).encode())
            for guids,mode,entry,accum in compound_cases:
                rows=rows_for(guids,mode);cpu=Composed(code,ccx_image,core,rows,entry,accum);expected=cpu.projection()
                r=[]
                for q in (KEY,other):
                    s,_,i=host_lookup(f,rows,q,0,2);r.append(ccx.Reply(s,i,s==0))
                out=ccx.Result()
                ok=(acc(accum,ccx.SAVED,ccx.INITIAL,c.byref(r[0]),c.byref(out)) if entry==ccx.ACC else
                    pair(ccx.INITIAL,ccx.SECOND,c.byref(r[0]),c.byref(r[1]),c.byref(out)))
                need(ok and out.snapshot()==expected,'native composed lookup mismatch')
                visited.update(cpu.visited);digest.update(json.dumps(expected).encode())
            s=c.c_uint32(0)
            need(not f(None,1,None,0,None,None,c.byref(s)) and not f(None,0,None,0,None,None,None),'bad host guard')
            need(f(None,0,None,0,None,None,c.byref(s)) and s.value==NOT_FOUND,'empty list unexpectedly accesses query')
    need(visited==set(code),'unvisited starts')
    print(json.dumps({'image_sha256':CORE,'ccx_image_sha256':ccx.CCX,'ranges':RANGES,'ccx_ranges':ccx.RANGES,
        'table_offset':TABLE_OFFSET,'slot':'0x20','builds':['-O0','-O2'],
        'direct_cases_per_build':len(direct_cases),'composed_cases_per_build':len(compound_cases),
        'cases_per_build':len(direct_cases)+len(compound_cases),'host_guard_and_empty_cases_per_build':3,
        'instruction_starts':len(code),'visited_instruction_starts':len(visited),
        'core_instruction_starts':len(direct),'ccx_instruction_starts':len(caller),
        'fixture_projection_sha256':digest.hexdigest(),
        'scope':'Whole original LocatePpi ordinary lookup leaf, optional and aliased outputs, descriptor order, and two CCX caller slices using native service; synthetic descriptor contents only, no provider implementation or hardware.'},indent=2))
if __name__=='__main__':main()
