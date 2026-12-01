#!/usr/bin/env python3
"""Decode a fixed IA-32 comparison routine and prove its AL model, not the compiled C."""
import ctypes as C
import hashlib, json, pathlib, struct, sys

BASE=0x09ba2ec0
START,END=0x5a3,0x5d4

def sha(b):return hashlib.sha256(b).hexdigest()
def require(ok):
    if not ok:raise ValueError('unexpected source or model')
def decode(b):
    require(sha(b)=='0447e64d0c688aecc1f324603f92610a7c5910f72c529924d56bb6bb6f2b0c01')
    code=b[START:END];require(sha(code)=='daa845d8735931efa285f274142000b21860eea91b5102a440bdaacd68a1c402')
    p=0;checks=[];branches=[]
    while len(checks)<4:
        if code[p:p+2]==b'\x8b\x01':off=0;p+=2
        elif code[p:p+2]==b'\x8b\x41':off=code[p+2];p+=3
        else:raise ValueError('unknown MOV')
        require(code[p:p+2]==b'\x3b\x05');q=struct.unpack_from('<I',code,p+2)[0]-BASE;p+=6
        require(0<=q<=len(b)-4 and code[p]==0x75)
        branches.append(p+2+int.from_bytes(code[p+1:p+2],'little',signed=True));p+=2
        checks.append((off,q,struct.unpack_from('<I',b,q)[0]))
    require(code[p:]==b'\xb0\x01\xc3\x32\xc0\xc3' and branches==[p+3]*4)
    require([a for a,_,_ in checks]==[0,4,8,12] and [q for _,q,_ in checks]==[0x6f0,0x6f4,0x6f8,0x6fc])
    return checks

def evaluate(data,checks):
    for off,_,value in checks:
        if int.from_bytes(data[off:off+4],'little')!=value:return 0
    return 1

def prove(checks,libpath):
    z=C.CDLL(str(libpath));ptr=C.c_void_p
    for name,args,ret in [('Z3_mk_config',[],ptr),('Z3_mk_context',[ptr],ptr),('Z3_del_config',[ptr],None),('Z3_del_context',[ptr],None),('Z3_eval_smtlib2_string',[ptr,C.c_char_p],C.c_char_p),('Z3_get_full_version',[],C.c_char_p)]:
        f=getattr(z,name);f.argtypes=args;f.restype=ret
    # Independent C expression model: byte equality, not a compiler lift.
    decl='(declare-const x (_ BitVec 128))'
    branch=' #x01 '
    for off,_,v in reversed(checks):
        branch=f'(ite (= ((_ extract {off*8+31} {off*8}) x) #x{v:08x}) {branch} #x00)'
    ref=b''.join(v.to_bytes(4,'little') for _,_,v in checks)
    eq='(and '+' '.join(f'(= ((_ extract {i*8+7} {i*8}) x) #x{v:02x})' for i,v in enumerate(ref))+')'
    text='\n'.join(['(set-logic QF_BV)',decl,f'(assert (not (= {branch} (ite {eq} #x01 #x00))))','(check-sat)'])
    cfg=z.Z3_mk_config();ctx=z.Z3_mk_context(cfg);z.Z3_del_config(cfg)
    try:result=z.Z3_eval_smtlib2_string(ctx,text.encode()).decode().strip();require(result=='unsat')
    finally:z.Z3_del_context(ctx)
    return dict(version=z.Z3_get_full_version().decode(),result=result,model=text,library_sha256=sha(libpath.read_bytes()))

def main():
    b=pathlib.Path(sys.argv[1]).read_bytes();checks=decode(b);ref=b[0x6f0:0x700]
    lib=C.CDLL(str(pathlib.Path(sys.argv[2]).resolve()));arr=C.c_uint8*16;f=lib.guid_equal;f.argtypes=[C.POINTER(C.c_uint8)]*2;f.restype=C.c_uint8
    cases=[ref]
    for i in range(16):
        for v in range(256):
            if v!=ref[i]:cases.append(ref[:i]+bytes([v])+ref[i+1:])
    for i in range(16):
        cases.append(bytes(v^255 if j>=i else v for j,v in enumerate(ref)))
    for data in cases:require(f(arr.from_buffer_copy(data),arr.from_buffer_copy(ref))==evaluate(data,checks))
    proof=prove(checks,pathlib.Path(sys.argv[3]));print(json.dumps(dict(method_range=[START,END],checks=[dict(input_offset=a,reference_file_offset=q) for a,q,_ in checks],cases=len(cases),proof={k:v for k,v in proof.items() if k!='model'},scope='AL only, readable RAM, immutable reference; decoded branch model vs byte-equality expression, not compiled binary proof'),indent=2))
if __name__=='__main__':main()
