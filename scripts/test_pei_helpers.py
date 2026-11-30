#!/usr/bin/env python3
"""Test audited slices in x86-64 mode, never run the PE or access hardware."""
import hashlib, pathlib, platform, subprocess, sys, tempfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
def sha(b): return hashlib.sha256(b).hexdigest()
def main():
    if platform.system()!='Linux' or platform.machine()!='x86_64': raise SystemExit('x86-64 Linux required')
    b=pathlib.Path(sys.argv[1]).read_bytes()
    if sha(b)!='1ed20987816edd1d3c86782ec38f7a4242229333bd76fa039bc1199509b2f957': raise ValueError('unexpected module')
    with tempfile.TemporaryDirectory() as t:
        p=pathlib.Path(t)
        for name,a,z,h in [('selector',0x31e,0x345,'ea7a33dc78a47503fc627e9cb8b95e2c40ab2dc30425f86779aee8e9a54b60f5'),('hob',0x5d3,0x601,'a4055e46b1a8defe5fa6b173334620fef40b36fad37eedefff5df7c7bfc50d26')]:
            if sha(b[a:z])!=h: raise ValueError('unexpected audited code')
            (p/(name+'.bin')).write_bytes(b[a:z])
        for opt in ('-O0','-O2'):
            subprocess.run(['cc','-m64','-Wall','-Wextra','-Werror',opt,str(ROOT/'verification/pei_entry.S'),str(ROOT/'verification/pei_test.c'),str(ROOT/'recovered/pei_helpers.c'),'-o','test'],cwd=p,check=True,timeout=30)
            subprocess.run([str(p/'test')],cwd=p,check=True,timeout=15)
if __name__=='__main__':main()
