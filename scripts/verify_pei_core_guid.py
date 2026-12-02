#!/usr/bin/env python3
"""Compare native GUID equality and inclusive HOB search, including GetHobList."""
import argparse
import ctypes as c
import hashlib,json,struct,subprocess,tempfile
from itertools import product
from pathlib import Path
from verify_pei_core_allocation import AllocationCPU,arena_fixture,hob
from verify_pei_core_relocation import GET_LIST,FIND_TYPE,GET
from verify_pei_core_pages import state_fixture
from verify_pei_core_hob import CORE,BASE,Arena,model_arena
from verify_pei_core_memory import ARENA,GUARD
from verify_pei_core_phit import RANGES as INIT_RANGES
from verify_spd_cache_read import ROOT,code_ranges,need
from verify_pmf7 import pinned
from verify_apob_memory_map import check_llvm
EQUAL,SEARCH,HEAD=0x09b0554d,0x09b05216,0x09b05245
FUNCTIONS={EQUAL-BASE:0x09b05571-BASE,SEARCH-BASE:HEAD-BASE,
           HEAD-BASE:0x09b05257-BASE,GET_LIST-BASE:FIND_TYPE-BASE,
           FIND_TYPE-BASE:SEARCH-BASE,GET-BASE:0x09b04327-BASE}
RANGES=tuple(FUNCTIONS.items())
KEY,OTHER=0x3800,0x3820
U8=c.c_uint8*16
class CPU(AllocationCPU):
    def call(self,target):
        if target==EQUAL:
            self.push(self.pc);self.pc=target
        else:
            super().call(target)
    def equal(self,a,b):
        self.mem[KEY:KEY+16]=a;self.mem[OTHER:OTHER+16]=b
        return self.run_allocation(EQUAL,(),{'ecx':KEY,'edx':OTHER})&255
    def search(self,key,start,head):
        self.mem[KEY:KEY+16]=key
        return self.run_allocation(HEAD if head else SEARCH,(),{'ecx':KEY,'edx':start})

def guid_hob(key,length,index):
    h=bytearray(hob(0xfffe,length,0,index));struct.pack_into("<H",h,0,4);h[8:24]=key;return bytes(h)

def compare(inv,llvm,source_root):
    path=inv/'local-only/pe'/f'{CORE}.efi';image=pinned(path,CORE)
    code=code_ranges(path,image,BASE,RANGES);check_llvm(code,image,llvm,BASE)
    init=code_ranges(path,image,BASE,INIT_RANGES);state=state_fixture()
    keys=[bytes((i*37+j*23)%256 for i in range(16)) for j in range(6)]
    fixtures=[(),(guid_hob(keys[0],24,1),),(hob(3,48),guid_hob(keys[1],40,2),guid_hob(keys[0],24,3),guid_hob(keys[1],48,4)),(hob(0xfffe,24),guid_hob(keys[2],32,3),hob(2,48),guid_hob(keys[3],24,4)),tuple(guid_hob(k,24+8*(i%3),i) for i,k in enumerate(keys+keys[::-1]))]
    visited=set();digest=hashlib.sha256();counts={'equal':0,'from':0,'head':0};results={'found':0,'not_found':0}
    with tempfile.TemporaryDirectory(prefix='pei-guid-') as tmp:
        models=[]
        for opt in ('-O0','-O2'):
            lib=Path(tmp)/('guid'+opt+'.so')
            subprocess.run(['gcc',opt,'-std=c11','-Wall','-Wextra','-Werror','-Wconversion','-pedantic','-fsanitize=undefined','-fno-sanitize-recover=undefined','-shared','-fPIC','-I',str(source_root/'include'),'-I',str(ROOT/'include'),str(source_root/'models/pei_core_guid.c'),'-o',str(lib)],check=True)
            l=c.CDLL(str(lib));eq=l.pei_core_guid_equal_model;eq.argtypes=[c.POINTER(c.c_uint8)]*2;eq.restype=c.c_bool
            f=l.pei_core_find_guid_from_model;f.argtypes=[c.POINTER(Arena),c.c_uint32,c.POINTER(c.c_uint8),c.POINTER(c.c_uint32)];f.restype=c.c_bool
            h=l.pei_core_find_guid_model;h.argtypes=[c.POINTER(Arena),c.POINTER(c.c_uint8),c.POINTER(c.c_uint32)];h.restype=c.c_bool
            models.append((eq,f,h))
        arena=arena_fixture(init,image,(),96)
        for key in keys:
            others=[key,*[key[:i]+bytes([key[i]^delta])+key[i+1:] for i,delta in product(range(16),(1,0x80,0xff))],*keys]
            for other in others:
                cpu=CPU(code,image,state,arena);expected=cpu.equal(key,other);visited.update(cpu.visited);counts['equal']+=1
                need(cpu.state_bytes()==state and cpu.arena_bytes()==arena,'comparator writes')
                for eq,_,_ in models:need(eq(U8.from_buffer_copy(key),U8.from_buffer_copy(other))==bool(expected),'GUID comparator differs')
                digest.update(repr((key,other,expected)).encode())
        for rows,key,space in product(fixtures,(*keys,bytes(16),bytes([255])*16),(0,96)):
            arena=arena_fixture(init,image,rows,space)
            starts=[ARENA,ARENA+56]
            for row in rows:starts.append(starts[-1]+len(row))
            for start,head in [(x,False) for x in starts]+[(ARENA,True)]:
                cpu=CPU(code,image,state,arena);expected=cpu.search(key,start,head)
                visited.update(cpu.visited);counts['head' if head else 'from']+=1;results['found' if expected else 'not_found']+=1
                need(cpu.state_bytes()==state and cpu.arena_bytes()==arena,'search writes')
                for _,f,h in models:
                    ab,a=model_arena(arena,ARENA);out=c.c_uint32(0xa5a5a5a5);k=U8.from_buffer_copy(key)
                    ok=h(c.byref(a),k,c.byref(out)) if head else f(c.byref(a),start,k,c.byref(out))
                    need(ok and out.value==expected and bytes(ab)==arena,'HOB GUID search differs')
                digest.update(repr((key,start,head,expected)).encode())
        for _,f,h in models:
            ab,a=model_arena(arena,ARENA);out=c.c_uint32(123);k=U8.from_buffer_copy(keys[0])
            need(not f(c.byref(a),ARENA+1,k,c.byref(out)) and out.value==123,'invalid start accepted')
            a.capacity=7
            need(not h(c.byref(a),k,c.byref(out)) and out.value==123 and bytes(ab)==arena,'short arena accepted')
    need(set(code)==visited,'unvisited GUID instructions')
    return {'image_sha256':CORE,'ranges':RANGES,'builds':['-O0','-O2'],'cases_per_build':counts,'search_results_per_build':results,'host_bounds_cases_per_build':2,'instruction_starts':len(code),'visited_instruction_starts':len(visited),'unvisited_rvas':[],'fixture_projection_sha256':digest.hexdigest(),'scope':'Complete ordinary GUID equality and inclusive HOB search through original GetHobList, bounded synthetic byte arrays; no physical memory access.'}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('inventory',type=Path);p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'));a=p.parse_args();print(json.dumps(compare(a.inventory,a.llvm_library,Path(__file__).resolve().parents[1]),indent=2))
if __name__=='__main__':main()
