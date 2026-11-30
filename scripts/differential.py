#!/usr/bin/env python3
"""Execute only three manually audited, hash-pinned, RAM-only leaf routines on x86-64 Linux; never load the PE."""
import hashlib, pathlib, platform, subprocess, sys, tempfile
ROOT = pathlib.Path(__file__).resolve().parents[1]
EXPECTED = '37a7a348119804a37e73081e3cb4737cbec809f392e64f5f009326cd86089e4a'
RANGES = [(0x2a0,0x2bd,'01875a58fd73e5ff7adcc365871ab793edb41d69ffbb4332d68fd66060912501'),(0x2c0,0x2fc,'4bf5f1d8df0543ebeba64bfbe5e7e79ef46905a607381c1e4c39128f443e8f84'),(0x300,0x31d,'a5f77b5ee2c7182cd97b67636ac988c3e08a40de5697b2bb65150b1a4c2fb183')]
def main():
    if platform.system()!='Linux' or platform.machine()!='x86_64': raise SystemExit('x86-64 Linux required')
    b=pathlib.Path(sys.argv[1]).read_bytes()
    if hashlib.sha256(b).hexdigest()!=EXPECTED: raise SystemExit('unexpected module')
    lines=[]
    for i,(a,z,h) in enumerate(RANGES):
        code=b[a:z]
        if hashlib.sha256(code).hexdigest()!=h: raise SystemExit('unexpected routine')
        lines.append('static const unsigned char code%d[]={%s};'%(i,','.join(str(x) for x in code)))
    with tempfile.TemporaryDirectory() as t:
        p=pathlib.Path(t); (p/'verified_bytes.h').write_text('\n'.join(lines)+'\n')
        for flags in [['-O2'],['-O0','-fsanitize=undefined','-fno-sanitize-recover=all']]:
            subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror',*flags,'-I',t,str(ROOT/'verification/differential.c'),str(ROOT/'recovered/memory_helpers.c'),str(ROOT/'recovered/zero_buffer.c'),'-o',str(p/'test')],check=True,timeout=30)
            subprocess.run([str(p/'test')],check=True,timeout=30)
if __name__=='__main__':main()
