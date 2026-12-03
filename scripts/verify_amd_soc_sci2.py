#!/usr/bin/env python3
"""Compare ordinary SCI2 GUID-HOB creation and table processing slices."""
import argparse
import ctypes as c
import hashlib,json,struct,subprocess,tempfile
from itertools import product
from pathlib import Path
from verify_amd_soc_heap import (HeapCPU,SOC,BASE,CORE,CORE_BASE,CREATE,BUILDER,WRAPPER,
    ARENA,GUARD,SYN_STACK,make_arena,layouts,model_arena,Arena,state_fixture)
from verify_spd_cache_read import ROOT,STOP,SAVED_REGISTERS,code_ranges,need
from verify_pmf7 import pinned
from verify_apob_memory_map import check_llvm
CREATE_ENTRY,QUERY,APPLY,APPLY_STOP,EPILOGUE,END=(0x09bd1310,0x09bd138d,0x09bd14c1,0x09bd164a,0x09bd164b,0x09bd1652)
INDEX,RECORD,ZERO_WRAP,ZERO=0x09bd4a02,0x09bd4a36,0x09bd1693,0x09bd0ee0
FUNCTIONS={a-BASE:z-BASE for a,z in ((CREATE_ENTRY,END),(INDEX,RECORD),(RECORD,0x09bd4a5e),
            (BUILDER,0x09bd1798),(WRAPPER,BUILDER),(ZERO_WRAP,0x09bd16a4),(ZERO,0x09bd0efd))}
FULL_RANGES=tuple(FUNCTIONS.items())
RANGES=tuple((a-BASE,z-BASE) for a,z in ((CREATE_ENTRY,QUERY),(APPLY,APPLY_STOP),(EPILOGUE,END)))+FULL_RANGES[1:]
CORE_FUNCTIONS={CREATE-CORE_BASE:0x09b043c9-CORE_BASE}
CORE_RANGES=tuple(CORE_FUNCTIONS.items())
GUID_VA=0x09bd9a20
GUID=bytes.fromhex('00e66546e6b1e6408910532729752854')
TABLE=ARENA+0x100
PROVIDER=ARENA+0x4000
SIZE=207
SIG=0x32494353

class CreateResult(c.Structure):
    _fields_=[('status',c.c_uint32),('service_status',c.c_uint32),
        ('service_address',c.c_uint32),('payload_address',c.c_uint32),('query_requested',c.c_bool)]
    def snapshot(self):
        return tuple(getattr(self,k) for k,_ in self._fields_)

class CPU(HeapCPU):
    def call(self,target):
        if target in (INDEX,RECORD,ZERO_WRAP,ZERO):
            self.push(self.pc);self.pc=target
        else:
            super().call(target)
    def step(self):
        end,op,args=self.code[self.pc]
        if self.pc in (0x09bd0ef4,0x09bd0ef8):
            self.visited.add(self.pc)
            width=4 if self.pc==0x09bd0ef4 else 1
            length=self.r['ecx']*width;dst=self.r['edi']
            need(not self.df and self.in_span(dst,length) and length<=0x1000,'zero helper span')
            self.mem[dst:dst+length]=bytes(length)
            self.r['edi']+=length;self.r['ecx']=0;self.pc=end
        elif op=='imul' and len(args)==2:
            self.visited.add(self.pc);self.write(args[0],self.read(args[0])*self.read(args[1]));self.pc=end
        elif op=='sete':
            self.visited.add(self.pc);self.write(args[0],int(self.z));self.pc=end
        else:
            super().step()
    def create(self):
        self.r.update(SAVED_REGISTERS);self.r.update(esp=SYN_STACK,ecx=0x3200)
        self.store(SYN_STACK,STOP,4);self.pc=CREATE_ENTRY
        for _ in range(3000):
            if self.pc in (QUERY,STOP):break
            self.step()
        need(self.pc in (QUERY,STOP) and len(self.creates)==1 and self.pending_create is None,'create slice boundary mismatch')
        kind,length,status,address=self.creates[0]
        need((kind,length)==(4,231),'wrong SCI2 HOB request')
        if self.pc==QUERY:
            sp=self.r['esp']
            need(status==0 and self.r['esi']==address+24 and
                 self.r['ecx']==3 and self.r['edx']==3 and
                 self.load(sp,4)==0 and self.load(sp+4,4)==1,'provider query boundary mismatch')
            return 0,status,address,self.r['esi'],True
        need(self.r['eax']==0x80000009 and self.r['esp']==SYN_STACK+4 and
             all(self.r[k]==v for k,v in SAVED_REGISTERS.items()),'failure return mismatch')
        return self.r['eax'],status,address,0,False
    def apply(self,table,provider):
        self.r.update(SAVED_REGISTERS);self.r.update(esp=SYN_STACK,esi=table)
        self.store(SYN_STACK+0x2c,provider,4);self.pc=APPLY
        for _ in range(100000):
            if self.pc==APPLY_STOP:break
            self.step()
        need(self.pc==APPLY_STOP and self.r['eax']==0 and self.r['esp']==SYN_STACK,'postprocess slice boundary mismatch')

def patch(arena,address,data):
    b=bytearray(arena);offset=GUARD+address-ARENA
    need(offset>=GUARD and offset+len(data)<=len(b)-GUARD,'fixture outside arena')
    b[offset:offset+len(data)]=data;return bytes(b)

def table_fixture(dims,signature=SIG,extent=None,lim0=4,lim1=64,pattern=0x55,base_layout=False):
    na,nb,nc=dims
    n=na*nb*nc
    # The regular builder shape has the exact original table offsets;
    # expanded synthetic shapes separate the bitmap and record areas.
    off0,off1,records=(0x5c,0x5d,0x5f) if base_layout else (0x40,0x50,0x100)
    count=n*7 if extent is None else extent
    size=max(records+count,0x34) if not base_layout else SIZE
    t=bytearray((i*29+pattern)%256 for i in range(size))
    struct.pack_into('<IIIII',t,0,signature,size,na,nb,nc)
    struct.pack_into('<IIIIII',t,0x1c,off0,lim0,off1,lim1,records,count)
    for i in range(off0,off1):t[i]=pattern
    for i in range(off1,records):t[i]=(pattern^0xaa)&255
    return bytes(t)

def provider_fixture(dims,mode):
    na,nb,nc=dims
    b=bytearray([0xff])*(0x30+0x33*na)
    for a in range(na):
        g=0x30+a*0x33
        b[g]=0xff if mode==0 or (mode==3 and a%2) else (a if mode!=2 else 99)
        for j in range(nb):
            q=g+1+j*0x19
            b[q]=0xff if mode==3 and j==1 else j
            for k in range(nc):
                i=q+1+k*3
                b[i]=0xff if mode==3 and k%3==0 else k if mode!=2 else 99
                b[i+1]=0x5a
                b[i+2]=(k+a+j)%2 if mode!=0 else 0
    return bytes(b)

def models(lib):
    create=lib.amd_soc_sci2_create_model;create.argtypes=[c.POINTER(Arena),c.POINTER(CreateResult)];create.restype=c.c_bool
    index=lib.amd_soc_sci2_index_model;index.argtypes=[c.POINTER(c.c_uint8),c.c_size_t,*([c.c_uint32]*3),c.POINTER(c.c_uint32)];index.restype=c.c_bool
    record=lib.amd_soc_sci2_record_model;record.argtypes=[c.POINTER(c.c_uint8),c.c_size_t,*([c.c_uint32]*4),c.POINTER(c.c_uint32)];record.restype=c.c_bool
    apply=lib.amd_soc_sci2_apply_model;apply.argtypes=[c.POINTER(c.c_uint8),c.c_size_t,c.POINTER(c.c_uint8),c.c_size_t];apply.restype=c.c_bool
    return create,index,record,apply

def compare(inv,llvm,source_root):
    socpath=inv/'local-only/pe'/f'{SOC}.efi';corepath=inv/'local-only/pe'/f'{CORE}.efi'
    soc=pinned(socpath,SOC);core=pinned(corepath,CORE)
    need(soc[GUID_VA-BASE:GUID_VA-BASE+16]==GUID,'wrong SCI2 GUID')
    sc=code_ranges(socpath,soc,BASE,RANGES);check_llvm(sc,soc,llvm,BASE)
    cc=code_ranges(corepath,core,CORE_BASE,CORE_RANGES);check_llvm(cc,core,llvm,CORE_BASE)
    code={**sc,**cc};state=state_fixture()
    counts={'create':0,'index':0,'record':0,'apply':0};visited=set();digest=hashlib.sha256()
    create_status={}
    with tempfile.TemporaryDirectory(prefix='sci2-') as tmp:
        compiled=[]
        for opt in ('-O0','-O2'):
            lib=Path(tmp)/('sci2'+opt+'.so')
            subprocess.run(['gcc',opt,'-std=c11','-Wall','-Wextra','-Werror','-Wconversion','-pedantic','-fsanitize=undefined','-fno-sanitize-recover=undefined','-shared','-fPIC','-I',str(source_root/'include'),'-I',str(ROOT/'include'),str(source_root/'models/amd_soc_sci2.c'),str(ROOT/'models/pei_core_hob.c'),str(ROOT/'models/apob_hob_build.c'),'-o',str(lib)],check=True)
            compiled.append(models(c.CDLL(str(lib))))
        for rows,space in product((layouts()[0],layouts()[1],layouts()[7]),(0,231,232,233,512)):
            arena=make_arena(rows,space,0x1000)
            cpu=CPU(code,soc,core,state,arena);expected=cpu.create();out=cpu.arena_bytes()
            need(cpu.state_bytes()==state,'create private state differs')
            visited.update(cpu.visited);counts['create']+=1
            key=hex(expected[0]);create_status[key]=create_status.get(key,0)+1
            digest.update(repr((space,expected,hashlib.sha256(out).hexdigest())).encode())
            for create,_,_,_ in compiled:
                ab,a=model_arena(arena,ARENA);r=CreateResult()
                need(create(c.byref(a),c.byref(r)) and (r.snapshot(),bytes(ab))==(expected,out),'SCI2 creation differs')
        # Direct entry comparison includes independent numeric overflow cases,
        # without dereferencing any returned arithmetic address.
        raw=make_arena((),96,0x6000)
        dims_list=((0,0,0),(1,2,8),(2,3,4),(32,2,8),(0xffffffff,0xfffffffe,0xffffffff))
        coords=((0,0,0),(0,1,7),(1,0,0),(1,2,3),(31,1,7),(0xffffffff,0,0),
                (0x80000000,0x12345678,0xfffffffe),(0xfffffffe,0xfffffffd,0xfffffffe))
        for dims,signature,xyz,record_bytes in product(dims_list,(SIG,0),coords,(0,1,7,112,0xffffffff)):
            t=bytearray(0x34)
            struct.pack_into('<IIIII',t,0,signature,0x34,*dims)
            struct.pack_into('<II',t,0x2c,0xfffffff0 if record_bytes==0xffffffff else 0x5f,record_bytes)
            arena=patch(raw,TABLE,t)
            cpu=CPU(code,soc,core,state,arena);idx=cpu.run(INDEX,(xyz[1],xyz[2]),{'ecx':TABLE,'edx':xyz[0]})
            need(cpu.arena_bytes()==arena and cpu.state_bytes()==state,'index writes')
            visited.update(cpu.visited);counts['index']+=1
            cpu=CPU(code,soc,core,state,arena);ptr=cpu.run(RECORD,(xyz[1],xyz[2]),{'ecx':TABLE,'edx':xyz[0]})
            need(cpu.arena_bytes()==arena and cpu.state_bytes()==state,'record writes')
            visited.update(cpu.visited);counts['record']+=1
            for _,index,record,_ in compiled:
                tb=(c.c_uint8*len(t)).from_buffer_copy(t);r=c.c_uint32()
                need(index(tb,len(t),*xyz,c.byref(r)) and r.value==idx,'index differs')
                need(record(tb,len(t),TABLE,*xyz,c.byref(r)) and r.value==ptr and bytes(tb)==t,'record differs')
            digest.update(repr((dims,signature,xyz,record_bytes,idx,ptr)).encode())
        def check_apply(arena,t,p,addr):
            cpu=CPU(code,soc,core,state,arena);cpu.apply(addr,PROVIDER);out=cpu.arena_bytes()
            need(cpu.state_bytes()==state,'postprocess private state differs')
            visited.update(cpu.visited)
            for _,_,_,apply in compiled:
                ab,a=model_arena(arena,ARENA)
                tp=c.cast(c.byref(ab,GUARD+addr-ARENA),c.POINTER(c.c_uint8))
                pp=c.cast(c.byref(ab,GUARD+PROVIDER-ARENA),c.POINTER(c.c_uint8))
                need(apply(tp,len(t),pp,len(p)) and bytes(ab)==out,'SCI2 flags differ')
            digest.update(repr((hashlib.sha256(arena).hexdigest(),hashlib.sha256(out).hexdigest())).encode())
            return out
        for dims,signature,pattern,mode,extent_mode in product(((0,2,8),(1,0,8),(1,2,0),(1,2,8),(2,1,4),(9,2,8),(3,2,5)),
                     (SIG,0),(0,0x55,0xff),(0,1,2,3),('full','short','zero')):
            extent=dims[0]*dims[1]*dims[2]*7
            count={'full':extent,'short':max(0,extent-7),'zero':0}[extent_mode]
            t=table_fixture(dims,signature,count,0,0,pattern)
            p=provider_fixture(dims,mode)
            arena=patch(patch(raw,TABLE,t),PROVIDER,p)
            check_apply(arena,t,p,TABLE);counts['apply']+=1
        # Compose the real publication with the later slice, inserting only
        # ordinary synthetic provider bitmap bytes between the slices.
        sequence_count=0
        for pattern,mode,space in product((0,0x55,0xff),(0,1,2,3),(232,512)):
            arena=make_arena((),space,0x6000)
            cpu=CPU(code,soc,core,state,arena);created=cpu.create();new=cpu.arena_bytes();visited.update(cpu.visited)
            need(created[4],'composed HOB creation failed')
            addr=created[3];off=GUARD+addr-ARENA
            t=bytearray(new[off:off+SIZE]);t[0x5c]=pattern;t[0x5d]=pattern^0xaa;t[0x5e]=pattern
            p=provider_fixture((1,2,8),mode)
            composed=patch(patch(new,addr,t),PROVIDER,p)
            result=check_apply(composed,t,p,addr)
            for create,_,_,apply in compiled:
                ab,a=model_arena(arena,ARENA);r=CreateResult()
                need(create(c.byref(a),c.byref(r)) and r.snapshot()==created and bytes(ab)==new,'composed create differs')
                ab[off:off+SIZE]=t
                po=GUARD+PROVIDER-ARENA;ab[po:po+len(p)]=p
                need(apply(c.cast(c.byref(ab,off),c.POINTER(c.c_uint8)),SIZE,
                    c.cast(c.byref(ab,po),c.POINTER(c.c_uint8)),len(p)) and bytes(ab)==result,'composed apply differs')
            sequence_count+=1
        zero_cases=0
        for size in (0,1,2,3,4,5,7,8,207):
            cpu=CPU(code,soc,core,state,raw);ret=cpu.run(ZERO_WRAP,(),{'ecx':TABLE,'edx':size})
            expected=patch(raw,TABLE,bytes(size))
            need(ret==TABLE and cpu.arena_bytes()==expected and cpu.state_bytes()==state,'zero dependency differs')
            visited.update(cpu.visited);zero_cases+=1
            digest.update(repr((size,ret,hashlib.sha256(expected).hexdigest())).encode())
        for _,_,_,apply in compiled:
            t=table_fixture((1,2,8));p=provider_fixture((1,2,8),1)
            tb=(c.c_uint8*len(t)).from_buffer_copy(t);pb=(c.c_uint8*len(p)).from_buffer_copy(p)
            need(not apply(tb,len(t),pb,0) and bytes(tb)==t,'short provider accepted')
            struct.pack_into('<I',tb,0x2c,0)
            before=bytes(tb)
            need(not apply(tb,len(t),pb,len(p)) and bytes(tb)==before,'overlapping table accepted')
    return {'image_sha256':SOC,'core_image_sha256':CORE,'ranges':RANGES,'core_ranges':CORE_RANGES,
        'builds':['-O0','-O2'],'cases_per_build':counts,'create_status_counts_per_build':create_status,
        'create_apply_sequences_per_build':sequence_count,'zero_dependency_cases':zero_cases,'host_bounds_cases_per_build':2,
        'soc_instruction_starts':len(sc),'core_instruction_starts':len(cc),'instruction_starts':len(code),
        'visited_instruction_starts':len(visited),'unvisited_soc_rvas':sorted(x-BASE for x in set(sc)-visited),
        'unvisited_core_rvas':sorted(x-CORE_BASE for x in set(cc)-visited),
        'fixture_projection_sha256':digest.hexdigest(),
        'scope':'SCI2 GUID HOB initialization up to first provider query, original index/address helpers, and later ordinary table processing slice with explicitly supplied synthetic provider data; no hardware or unresolved middle path.'}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('inventory',type=Path)
    p.add_argument('--llvm-library',type=Path,default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'));a=p.parse_args()
    print(json.dumps(compare(a.inventory,a.llvm_library,Path(__file__).resolve().parents[1]),indent=2))
if __name__=='__main__':main()
