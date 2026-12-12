#!/usr/bin/env python3
"""Re-run offline models; optional separately audited native leaf-slice tests."""
import argparse, hashlib, json, pathlib, subprocess, sys, tempfile
ROOT=pathlib.Path(__file__).resolve().parents[1]

def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    p=argparse.ArgumentParser();p.add_argument('prepared',type=pathlib.Path);p.add_argument('output',type=pathlib.Path);p.add_argument('--z3-library',required=True,type=pathlib.Path);p.add_argument('--audited-native',action='store_true',help='also execute only the hash-pinned leaf slices used in stage 2/4; never load entire firmware')
    p.add_argument('--llvm-library', type=pathlib.Path)
    a=p.parse_args()
    prepared=a.prepared.resolve();out=a.output.resolve();out.mkdir(exist_ok=False)
    def pe(h):
        f=prepared/'inventory'/'local-only'/'pe'/(h+'.efi')
        if sha(f.read_bytes())!=h:raise ValueError('wrong extracted module')
        return f
    z=a.z3_library.resolve()
    if sha(z.read_bytes())!='7accc397d4ac387468b09489bdaff9d82bfac4ca6a7e339b8fbb2167edf9c1c0':raise ValueError('wrong tested solver library')
    spd=pe('0447e64d0c688aecc1f324603f92610a7c5910f72c529924d56bb6bb6f2b0c01');ram=pe('37a7a348119804a37e73081e3cb4737cbec809f392e64f5f009326cd86089e4a');selector=pe('1ed20987816edd1d3c86782ec38f7a4242229333bd76fa039bc1199509b2f957')
    decoded=prepared/'decoded-main.bin'
    if sha(decoded.read_bytes())!='6f7266ae5c789447fa0b48d1bcaaa8c3e78131abc6483c9e510986b6eee8704a':raise ValueError('wrong decoded stream')
    results={}
    def run(name,script,*args):
        proc=subprocess.run([sys.executable,str(ROOT/'scripts'/script),*map(str,args)],check=True,capture_output=True,timeout=180)
        (out/(name+'.txt')).write_bytes(proc.stdout);results[name]=sha(proc.stdout);return proc.stdout
    run('spd-selector-proof','prove_spd_model.py',z)
    with tempfile.TemporaryDirectory() as t:
        for name,source,script,args in [('thermal','thermal_model.c','thermal_subset.py',[decoded]),('spd-read','spd_read_model.c','test_spd_read.py',[spd]),('guid-equal','guid_equal.c','verify_guid_equal.py',[spd])]:
            outputs=[]
            for tag,flags in [('O2',['-O2']),('ubsan',['-O0','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
                lib=pathlib.Path(t)/(name+'-'+tag+'.so')
                subprocess.run(['cc','-Wall','-Wextra','-Werror','-shared','-fPIC',*flags,str(ROOT/'recovered'/source),'-o',str(lib)],check=True,timeout=30)
                extra = [z] if name == 'guid-equal' else []
                if name == 'spd-read' and a.llvm_library:
                    extra = ['--llvm-library', a.llvm_library.resolve(strict=True)]
                outputs.append(run(name+'-'+tag,script,*args,lib,*extra))
            if outputs[0]!=outputs[1]:raise ValueError('model build reports differ: '+name)
    if a.audited_native:
        run('x64-memory-native','differential.py',ram)
        run('pei-helper-slices','test_pei_helpers.py',selector)
    summary=dict(reports=results,native_audited_slice_tests=a.audited_native,scope='reproduction of finite scoped checks; not hardware or whole-firmware equivalence')
    (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
