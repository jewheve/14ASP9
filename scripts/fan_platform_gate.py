#!/usr/bin/env python3
"""Offline identity-gate evidence for the exact diagnostic PE. No firmware execution."""
import argparse, hashlib, json, pathlib, re, struct, subprocess

PE = '04dfac7b59b3e1b8a4c3a5ba64aa0e3b961aa588274b57329925da8ea96583b3'
MAIN = '6f7266ae5c789447fa0b48d1bcaaa8c3e78131abc6483c9e510986b6eee8704a'
RANGES = [(0x1d2d,0x1d43),(0x1d6c,0x1de7),(0x5bf9,0x5c4f),(0x719d,0x71bf),(0x7252,0x7261),(0x4a1b1,0x4a25c),(0x4ae45,0x4aee4),(0x4aee4,0x4b05f),(0x4b4b6,0x4b5eb),(0x4e2db,0x4e45b),(0xb0373,0xb03c2),(0xb3424,0xb34bb),(0xb34bb,0xb373d),(0xb373d,0xb3bde)]
ROW = re.compile(r'^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s+)+)(\S.*)$')
def sha(b): return hashlib.sha256(b).hexdigest()
def need(ok, reason):
    if not ok: raise ValueError(reason)
def text16(b,p):
    need(0<=p<=len(b)-2,'string bounds')
    for q in range(p,min(len(b)-1,p+512),2):
        if b[q:q+2]==b'\0\0': return b[p:q].decode('utf-16le')
    raise ValueError('unterminated string')
def table(b,p,n):
    refs=struct.unpack_from('<'+'Q'*n,b,p)
    need(refs[-1]==0 and all(refs[:-1]),'table sentinel')
    return [text16(b,x) for x in refs[:-1]]
def rows(path,b,a,z,cmd):
    out={}
    s=subprocess.run(cmd+[f'--start-address={a}',f'--stop-address={z}',str(path)],capture_output=True,text=True,check=True,timeout=15).stdout
    for line in s.splitlines():
        m=ROW.match(line)
        if m:
            p=int(m[1],16); raw=bytes.fromhex(m[2]); need(a<=p<p+len(raw)<=z and b[p:p+len(raw)]==raw,'instruction bytes');out[p]=raw
    p=a
    for q,raw in sorted(out.items()):
        need(p==q,'instruction gap');p+=len(raw)
    need(p==z,'range end');return out

def extract_id(version,three_prefix,suffix):
    # Pure data result, assumes successful services; not EFI status or allocation model.
    if len(version)<8: return None
    n=3 if version[0] in three_prefix else 2
    return version[:n] if version[n:n+2]==suffix else None

def reference(version,three_prefix,suffix):
    # Independent explicit branch/character model of the audited extraction logic.
    if len(version)<=7: return None
    if any(version[0]==c for c in three_prefix):
        if version[3]!=suffix[0] or version[4]!=suffix[1]:return None
        return ''.join((version[0],version[1],version[2]))
    if version[2]!=suffix[0] or version[3]!=suffix[1]:return None
    return ''.join((version[0],version[1]))

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('image', type=pathlib.Path)
    parser.add_argument('decoded', type=pathlib.Path)
    parser.add_argument('--llvm-library', type=pathlib.Path)
    args = parser.parse_args()
    path=args.image.resolve(); b=path.read_bytes()
    decoded=args.decoded.read_bytes()
    if args.llvm_library:
        from setup_code_xrefs import LengthChecker
        checker = LengthChecker(args.llvm_library.resolve(strict=True))
    need(sha(b)==PE and sha(decoded)==MAIN,'wrong input')
    reports=[]
    for a,z in RANGES:
        g=rows(path,b,a,z,['objdump','-d','-w','-Mintel'])
        if args.llvm_library:
            l = {pc: raw for pc, (raw, _) in checker.decode_window(0x8664, b[a:z], a).items()}
        else:
            l=rows(path,b,a,z,['llvm-objdump','-d','--x86-asm-syntax=intel'])
        need(g==l,'disassembly disagreement')
        reports.append(dict(start=a,end=z,sha256=sha(b[a:z]),rows=len(g)))
    three=text16(b,0xdc698);suffix=text16(b,0xdc626)
    need(three=='MNOPQRSTV' and suffix=='ET','unexpected grammar')
    ids=table(b,0x157ec0,166)
    need(len(set(ids))==165 and all(re.fullmatch('[A-Z0-9]{2,3}',s) for s in ids),'unexpected IDs')
    need(all(len(s)==(3 if s[0] in three else 2) for s in ids),'ID length mismatch')
    # Cases generated solely from public version label, allowed short IDs and synthetic suffixes.
    cases=['PSCN24WW','', 'PSCN24W','N30ET00WW','G1ET00WW']
    for ident in ids:
        for tail in ('ET00WW','et00WW','ET','XX00WW','ET99WW'):
            cases.extend((ident+tail,ident.lower()+tail))
    for v in cases:
        need(extract_id(v,three,suffix)==reference(v,three,suffix),'model mismatch')
    need(all(extract_id(i+'ET00WW',three,suffix)==i for i in ids),'positive ID case')
    for v in ('PSCN24WW','PSCN24W'):
        need(extract_id(v,three,suffix) is None,'unexpected PSCN result')
    p=decoded.find('PSCN24WW'.encode('utf-16le'))
    need(p==0xed23b2 and decoded.count('PSCN24WW'.encode('utf-16le'))==1,'version label mismatch')
    print(json.dumps(dict(module_sha256=PE,decoded_main_sha256=MAIN,version_label_offset=p,version_label='PSCN24WW',three_character_initials=three,required_suffix=suffix,allowlist_count=len(ids),allowlist_sha256=sha('\n'.join(ids).encode()),short_id_length_counts={str(n):sum(len(s)==n for s in ids) for n in (2,3)},subtable_counts=[len(table(b,p,n)) for p,n in ((0x158400,7),(0x158440,31),(0x158540,5))],synthetic_model_cases=len(cases),pscn24ww_id=extract_id('PSCN24WW',three,suffix),ranges=reports,matched_instruction_rows=sum(r['rows'] for r in reports),scope='Static identity-gate dataflow and two pure expression models; no execution of identity method, SMBIOS runtime values or complete provider validation'),indent=2))
if __name__=='__main__':main()
