#!/usr/bin/env python3
"""Offline differential test: interpret a hash-pinned IA-32 routine, mock two callees.
Uses GNU and LLVM disassembly for byte boundaries; not a general CPU emulator.
No instructions or calls from the input are executed on the host CPU.
"""
import argparse
import ctypes as C
import hashlib, itertools, json, pathlib, re, subprocess

BASE=0x09ba2ec0
START,END=BASE+0x4c9,BASE+0x572
READ,PAGE=BASE+0x626,BASE+0x642
MASK=0xffffffff
BUF,STACK=0x1000,0x8000
STOP=0xdeadbeef

def sha(b): return hashlib.sha256(b).hexdigest()
def get_code(path, llvm_library=None):
    b=path.read_bytes()
    if sha(b)!='0447e64d0c688aecc1f324603f92610a7c5910f72c529924d56bb6bb6f2b0c01' or sha(b[0x4c9:0x572])!='cb9756d0cd45e99f186d49a01b44cfac473819970f69a696986f86d6d6113825':
        raise ValueError('unexpected module')
    common=[f'--start-address={START}',f'--stop-address={END}']
    cmds=[['objdump','-d','-Mintel',*common,str(path)],['llvm-objdump','-d','--x86-asm-syntax=intel',*common,str(path)]]
    parsed=[]
    for cmd in cmds[:1] if llvm_library else cmds:
        text=subprocess.run(cmd,check=True,capture_output=True,text=True,timeout=10).stdout
        rows={}
        for line in text.splitlines():
            m=re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)(\S.*)$',line)
            if not m:continue
            va=int(m[1],16);raw=bytes.fromhex(m[2]);asm=m[3].split('#')[0].strip().lower()
            rows[va]=(raw,asm)
        parsed.append(rows)
    if llvm_library:
        from setup_code_xrefs import LengthChecker
        checker = LengthChecker(llvm_library.resolve(strict=True))
        parsed.append(checker.decode_window(0x14c, b[START-BASE:END-BASE], START))
    if {k:v[0] for k,v in parsed[0].items()}!={k:v[0] for k,v in parsed[1].items()}:raise ValueError('disassembly boundary mismatch')
    p=START;rows=parsed[0];out={}
    while p<END:
        raw,asm=rows[p]
        if raw!=b[p-BASE:p-BASE+len(raw)]:raise ValueError('instruction byte mismatch')
        op,_,args=asm.partition(' ');args=args.strip()
        if op in ('call','jl','js','jne','jb','jmp'):
            args=str(int.from_bytes(raw[1:],'little',signed=True)+p+len(raw))
        out[p]=(p+len(raw),op,args.split(',') if args else [])
        p+=len(raw)
    if p!=END:raise ValueError('bad boundary')
    return out

class Mock:
    def __init__(self,address,typ,fail1,fail2,type_error,page_error):
        self.address=address&127;self.typ=typ;self.fail1=fail1;self.fail2=fail2
        self.type_error=type_error;self.page_error=page_error;self.phase=0;self.n=0;self.trace=[]
    def read(self,packed):
        if (packed>>1)&127!=self.address:raise ValueError('address mismatch')
        idx=packed>>8
        # Type read repeats byte 2; it is distinguishable by sequence, not command.
        first_count=256 if self.fail1 is None else self.fail1+1
        if self.phase==0 and self.n==first_count:
            if idx!=2:raise ValueError('missing type read')
            v=self.typ;s=0x8000000e if self.type_error else 3
            self.phase=1;self.n=0
        else:
            if idx!=self.n:raise ValueError('unexpected read index')
            v=(idx*37+self.phase*11+23)&255
            fail=self.fail1 if self.phase==0 else self.fail2
            s=0x80000007 if self.n==fail else (self.n&3)
            self.n+=1
        self.trace.append(('read',packed,v,s));return v,s
    def page(self,packed):
        s=0x80000007 if self.page_error else 0
        self.trace.append(('page',packed,s))
        if packed==0x6e:self.phase=2;self.n=0
        elif packed==0x6c:self.phase=3
        else:raise ValueError('unexpected page event')
        return s

class CPU:
    def __init__(self,code,address,mock):
        self.code=code;self.mock=mock;self.r={x:0 for x in ('eax','ebx','ecx','edx','esi','edi','ebp','esp')}
        self.r['esp']=STACK;self.mem=bytearray(0x9000);self.mem[BUF-8:BUF+520]=bytes([0xa5])*528
        for i,v in enumerate((STOP,0,address,BUF)):self.store(STACK+4*i,v,4)
        self.pc=START;self.z=self.s=self.c=self.o=False
    def load(self,p,n):
        if not (0<=p<=len(self.mem)-n):raise ValueError('read bounds')
        return int.from_bytes(self.mem[p:p+n],'little')
    def store(self,p,v,n):
        if not (0<=p<=len(self.mem)-n):raise ValueError('write bounds')
        self.mem[p:p+n]=(v&((1<<(8*n))-1)).to_bytes(n,'little')
    def addr(self,x):
        m=re.fullmatch(r'\[(e\w+)(?:\+(0x[0-9a-f]+))?\]',x.replace(' ',''))
        if not m:raise ValueError(x)
        return (self.r[m[1]]+int(m[2] or '0',0))&MASK
    def width(self,x): return 8 if x in ('al','bl') or x.startswith('byte ptr') else 32
    def read(self,x):
        if x in self.r:return self.r[x]
        if x in ('al','bl'):return self.r['e'+x[0]+'x']&255
        if '[' in x:return self.load(self.addr(x[x.index('['):]),self.width(x)//8)
        return int(x,0)
    def write(self,x,v):
        if x in self.r:self.r[x]=v&MASK
        elif x in ('al','bl'):
            r='e'+x[0]+'x';self.r[r]=(self.r[r]&~255)|(v&255)
        elif '[' in x:self.store(self.addr(x[x.index('['):]),v,self.width(x)//8)
        else:raise ValueError(x)
    def push(self,v):self.r['esp']-=4;self.store(self.r['esp'],v,4)
    def pop(self):
        p=self.r['esp'];self.r['esp']+=4;return self.load(p,4)
    def cmp(self,a,b,w):
        mask=(1<<w)-1;sign=1<<(w-1);a&=mask;b&=mask;v=(a-b)&mask
        self.z=v==0;self.s=bool(v&sign);self.c=a<b;self.o=bool((a^b)&(a^v)&sign)
    def run(self):
        for step in range(20000):
            if self.pc==STOP:return self.r['eax'],bytes(self.mem[BUF-8:BUF+520])
            nxt,op,args=self.code[self.pc];self.pc=nxt
            x=args[0] if args else '';y=args[1] if len(args)>1 else ''
            if op=='push':self.push(self.read(x))
            elif op=='pop':self.write(x,self.pop())
            elif op in ('mov','movzx'):self.write(x,self.read(y))
            elif op=='lea':self.write(x,self.addr(y))
            elif op in ('xor','and','or','add','shl'):
                a,b=self.read(x),self.read(y);self.write(x,{'xor':lambda:a^b,'and':lambda:a&b,'or':lambda:a|b,'add':lambda:a+b,'shl':lambda:a<<(b&31)}[op]())
                # Flags from these instructions are dead before each branch in this slice.
            elif op=='inc':self.write(x,self.read(x)+1) # flags dead here
            elif op=='cmp':self.cmp(self.read(x),self.read(y),self.width(x))
            elif op=='test':self.cmp(self.read(x)&self.read(y),0,self.width(x))
            elif op in ('jl','js','jne','jb','jmp'):
                if {'jl':self.s!=self.o,'js':self.s,'jne':not self.z,'jb':self.c,'jmp':True}[op]:self.pc=int(x)
            elif op=='call':
                t=int(x)
                if t==READ:
                    v,s=self.mock.read(self.r['ecx']);self.store(self.r['edx'],s,4);self.write('al',v)
                elif t==PAGE:
                    s=self.mock.page(self.r['ecx']);self.store(self.load(self.r['esp'],4),s,4);self.write('al',0)
                else:raise ValueError('unexpected callee')
            elif op=='ret':self.pc=self.pop()
            else:raise ValueError(op)
        raise ValueError('instruction budget exhausted')

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('image', type=pathlib.Path)
    parser.add_argument('model', type=pathlib.Path)
    parser.add_argument('--llvm-library', type=pathlib.Path)
    args = parser.parse_args()
    code = get_code(args.image, args.llvm_library)
    lib=C.CDLL(str(args.model.resolve()))
    R=C.CFUNCTYPE(C.c_uint8,C.c_void_p,C.c_uint32,C.POINTER(C.c_uint32))
    P=C.CFUNCTYPE(None,C.c_void_p,C.c_uint32,C.POINTER(C.c_uint32))
    f=lib.spd_read_model;f.argtypes=[C.c_uint8,C.POINTER(C.c_uint8),C.c_void_p,R,P];f.restype=C.c_uint32
    count=events=0
    # Cross product exercises normal and failed reads, type-read and page-call errors.
    for scenario in itertools.product((0x50,0xd3),(0x0b,0x0c),(None,0,2,255),(None,0,127,255),(False,True),(False,True)):
        a=Mock(*scenario);b=Mock(*scenario);cpu=CPU(code,scenario[0],a)
        expected,mem=cpu.run();arr=(C.c_uint8*528)(*([0xa5]*528));errors=[]
        @R
        def rd(_,packed,status):
            try:v,s=b.read(packed);status[0]=s;return v
            except Exception as e:errors.append(str(e));return 0
        @P
        def pg(_,packed,status):
            try:status[0]=b.page(packed)
            except Exception as e:errors.append(str(e))
        actual=f(scenario[0],C.cast(C.byref(arr,8),C.POINTER(C.c_uint8)),None,rd,pg)
        if errors or expected!=actual or mem!=bytes(arr) or a.trace!=b.trace:raise ValueError((scenario,errors,expected,actual))
        count+=1;events+=len(a.trace)
    print(json.dumps(dict(cases=count,mock_events=events,instructions=len(code),scope='offline IA-32 subset interpretation vs compiled C, mocks only; full RAM buffer, return status and callback trace'),indent=2))
if __name__=='__main__':main()
