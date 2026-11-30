#!/usr/bin/env python3
"""Restricted offline AML parser/evaluator for THERMAL0 _TMP/_CRT only.
No hardware access; mutex and object presence are mock state, not ACPI emulation.
"""
import hashlib, json, pathlib, sys

def sha(b): return hashlib.sha256(b).hexdigest()
class Parser:
    def __init__(self,b,p): self.b=b; self.p=p
    def take(self,n):
        p=self.p;self.p+=n
        if self.p>len(self.b): raise ValueError('truncated AML')
        return self.b[p:self.p]
    def byte(self): return self.take(1)[0]
    def pkg(self):
        p=self.p;c=self.byte();n=c>>6
        length=(c&63) if not n else (c&15)|sum(self.byte()<<(4+8*i) for i in range(n))
        return p+length
    def name(self):
        if self.b[self.p]==0x5c:
            self.take(1)
            if self.byte()!=0x2f: raise ValueError('unsupported absolute name')
            return '\\'+'.'.join(self.take(4).decode('ascii') for _ in range(self.byte()))
        return self.take(4).decode('ascii')
    def expr(self):
        c=self.byte()
        if c in (0,1): return ['int',c]
        if c in (10,11): return ['int',int.from_bytes(self.take(c-9),'little')]
        if c==0x60:return ['local']
        if c==0x93:return ['eq',self.expr(),self.expr()]
        if c in (0x72,0x77):return ['add' if c==0x72 else 'mul',self.expr(),self.expr(),self.expr()]
        if c==0x5b and self.byte()==0x12:return ['exists',self.name(),self.expr()]
        if c==0x5c or 65<=c<=90 or c==95:
            self.p-=1;return ['name',self.name()]
        raise ValueError(f'unsupported expression {c:02x}')
    def stmts(self,end):
        out=[]
        while self.p<end:
            c=self.byte()
            if c==0xa0:
                e=self.pkg();pred=self.expr();out.append(['if',pred,self.stmts(e)])
            elif c==0x70:out.append(['store',self.expr(),self.expr()])
            elif c==0xa4:out.append(['return',self.expr()])
            elif c==0x5b:
                op=self.byte();name=self.name()
                if op==0x23:out.append(['acquire',name,int.from_bytes(self.take(2),'little')])
                elif op==0x27:out.append(['release',name])
                else:raise ValueError('unsupported extended statement')
            elif c in (0x72,0x77):self.p-=1;out.append(self.expr())
            else:raise ValueError(f'unsupported statement {c:02x}')
        if self.p!=end:raise ValueError('package mismatch')
        return out
    def method(self):
        if self.byte()!=0x14:raise ValueError('not MethodOp')
        e=self.pkg();name=self.name();flags=self.byte();body=self.stmts(e)
        return dict(name=name,flags=flags,end=e,body=body)

def evaluate(method,env):
    local=0;events=[]
    def put(target,value):
        nonlocal local
        if target==['local']:local=value
        elif target!=['int',0]:raise ValueError('unsupported target')
    def expr(x):
        k=x[0]
        if k=='int':return x[1]
        if k=='local':return local
        if k=='name':return env[x[1]]
        if k=='exists':
            if x[2]!=['int',0]:raise ValueError('unsupported CondRefOf target')
            return int(x[1] in env)
        if k=='eq':return int(expr(x[1])==expr(x[2]))
        if k in ('add','mul'):
            a,b=expr(x[1]),expr(x[2]);v=a+b if k=='add' else a*b;put(x[3],v);return v
        raise ValueError(k)
    def run(body):
        for x in body:
            k=x[0]
            if k=='if':
                if expr(x[1]):
                    result=run(x[2])
                    if result is not None:return result
            elif k=='store':put(x[2],expr(x[1]))
            elif k=='return':return expr(x[1])
            elif k in ('acquire','release'):events.append(x)
            else:expr(x)
        return None
    return run(method['body']),events

def main():
    b=pathlib.Path(sys.argv[1]).read_bytes()
    if sha(b)!='6f7266ae5c789447fa0b48d1bcaaa8c3e78131abc6483c9e510986b6eee8704a':raise ValueError('wrong stream')
    d=b[0xd82f94:0xd82f94+2363]
    if sha(d)!='a7a9ca94ffcf79ad319d4fb8ae94fa8ad64aa04c4404fb64c294fc93a04b3513' or sum(d)%256:raise ValueError('wrong table')
    tmp=Parser(d,0x6b9).method();crt=Parser(d,0x906).method()
    if (tmp['name'],tmp['end'],crt['name'],crt['end'])!=('_TMP',0x791,'_CRT',0x91c):raise ValueError('unexpected methods')
    import ctypes
    lib=ctypes.CDLL(str(pathlib.Path(sys.argv[2]).resolve()))
    lib.tmp_result.argtypes=[ctypes.c_int]*3+[ctypes.c_uint8];lib.tmp_result.restype=ctypes.c_uint32
    lib.crt_result.argtypes=[ctypes.c_uint8];lib.crt_result.restype=ctypes.c_uint32
    prefix='\\_SB_.PCI0.LPC0.EC0_.';count=0
    for av in (None,0,1,2):
        for lock in (False,True):
            for sensor in (False,True):
                for value in range(256):
                    env={}
                    if av is not None:env[prefix+'ECAV']=av
                    if lock:env[prefix+'Z009']=0
                    if sensor:env[prefix+'TCPU']=value
                    result,events=evaluate(tmp,env)
                    active=av==1 and lock
                    if result!=lib.tmp_result(av==1,lock,sensor,value):raise ValueError('TMP mismatch')
                    if events!=([['acquire',prefix+'Z009',65535],['release',prefix+'Z009']] if active else []):raise ValueError('trace mismatch')
                    count+=1
    for v in range(256):
        if evaluate(crt,{'CRTT':v})[0]!=lib.crt_result(v):raise ValueError('CRT mismatch')
    print(json.dumps(dict(tmp=tmp,crt=crt,counts={'tmp':count,'crt':256},scope='mock arithmetic and branches only, no AML interpreter or device execution'),indent=2))
if __name__=='__main__':main()
