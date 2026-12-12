#!/usr/bin/env python3
"""Offline, exact-hash fan read callback test. Only audited local slice runs."""
import argparse, hashlib, json, pathlib, platform, re, subprocess, tempfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
PE='04dfac7b59b3e1b8a4c3a5ba64aa0e3b961aa588274b57329925da8ea96583b3'
SLICE='1d9394292e0b69ec2771922b851663b5cca1d531fe3b4c2a186765abc15e95ff'
RANGES=[(0x25231,0x252b2),(0x25b95,0x25c19),(0x260f4,0x262cc),(0xce6f8,0xce764),(0xd1c78,0xd1cc4),(0x71803,0x71860),(0xb0373,0xb03c2),(0xb38af,0xb398f),(0x34ec9,0x34ff8),(0xad94f,0xad970),(0x49e2b,0x49f46),(0x2bd,0x336),(0xbd4a,0xbd5f),(0x1226,0x122c)]
ROW=re.compile(r'^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s+)+)(\S.*)$')
def sha(b):return hashlib.sha256(b).hexdigest()
def require(ok,msg):
    if not ok:raise ValueError(msg)
def rows(path,raw,a,z,cmd):
    result={}
    s=subprocess.run(cmd+[f'--start-address={a}',f'--stop-address={z}',str(path)],capture_output=True,text=True,check=True,timeout=15).stdout
    for line in s.splitlines():
        m=ROW.match(line)
        if m:
            p=int(m[1],16);v=bytes.fromhex(m[2]);require(a<=p<p+len(v)<=z and v==raw[p:p+len(v)],'byte mismatch');result[p]=v
    p=a
    for q,v in sorted(result.items()):require(q==p,'boundary gap');p+=len(v)
    require(p==z,'range not consumed');return result

def main():
    require(platform.system()=='Linux' and platform.machine()=='x86_64','x86-64 Linux required')
    parser = argparse.ArgumentParser()
    parser.add_argument('image', type=pathlib.Path)
    parser.add_argument('--llvm-library', type=pathlib.Path)
    args = parser.parse_args()
    path=args.image.resolve();b=path.read_bytes();require(sha(b)==PE,'wrong PE')
    if args.llvm_library:
        from setup_code_xrefs import LengthChecker
        checker = LengthChecker(args.llvm_library.resolve(strict=True))
    code=b[0x49e2b:0x49f46];require(sha(code)==SLICE,'wrong slice')
    rec=[]
    for a,z in RANGES:
        g=rows(path,b,a,z,['objdump','-d','-w','-Mintel'])
        if args.llvm_library:
            l = {pc: raw for pc, (raw, _) in checker.decode_window(0x8664, b[a:z], a).items()}
        else:
            l=rows(path,b,a,z,['llvm-objdump','-d','--x86-asm-syntax=intel'])
        require(g==l,'engine boundary mismatch')
        rec.append(dict(start=a,end=z,sha256=sha(b[a:z]),matched_instruction_rows=len(g)))
    results=[]
    with tempfile.TemporaryDirectory() as t:
        p=pathlib.Path(t);(p/'fan-original.bin').write_bytes(code)
        for tag,opts in [('O2',['-O2']),('ubsan',['-O0','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
            subprocess.run(['cc','-Wall','-Wextra','-Werror',*opts,str(ROOT/'verification/fan_original.S'),str(ROOT/'recovered/fan_read_model.c'),str(ROOT/'verification/test_fan_read.c'),'-o','test'],cwd=p,check=True,timeout=30)
            output=subprocess.run([str(p/'test')],cwd=p,check=True,capture_output=True,text=True,timeout=30).stdout.strip();require(output=='PASS cases=267779','unexpected test output');results.append(dict(build=tag,stdout=output))
    print(json.dumps(dict(module_sha256=PE,slice_sha256=SLICE,ranges=rec,total_matching_rows=sum(r['matched_instruction_rows'] for r in rec),builds=results,cases_total=535558,scope='audited userspace slice with synthetic byte callbacks, no hardware execution; compare return, buffer guards and callback order; not whole-function hardware or timing equivalence'),indent=2))
if __name__=='__main__':main()
