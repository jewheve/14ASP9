#!/usr/bin/env python3
"""Bounded HII string framing and question-token candidates, not runtime HII linkage."""
import collections, hashlib, json, pathlib, re, struct, sys

def sha(b):return hashlib.sha256(b).hexdigest()
def require(ok):
    if not ok:raise ValueError('invalid string block')
def parse(b,p,n,h,o,lang):
    q=p+o;z=p+n;strings={};skipped=0;blocks=collections.Counter();sid=1
    def get(k):
        nonlocal q
        require(q+k<=z);v=int.from_bytes(b[q:q+k],'little');q+=k;return v
    while q<z:
        op=get(1);blocks[op]+=1
        if op==0:
            require(q==z)
            return dict(offset=p,length=n,sha256=sha(b[p:z]),language=lang.decode('ascii'),header_size=h,string_info_offset=o,defined_ids=len(strings),max_id=sid-1,skipped_ids=skipped,blocks={hex(k):v for k,v in sorted(blocks.items())}),strings
        if 0x10<=op<=0x17:
            wide=op>=0x14
            if op&1:get(1)
            count=get(2) if op&2 else 1
            require(count>0 and count+sid<=65536)
            for _ in range(count):
                a=q
                if wide:
                    while get(2):pass
                else:
                    end=b.find(b'\0',q,z);require(end>=0);q=end+1
                strings[sid]=[a,q-a,'UCS2' if wide else 'SCSU'];sid+=1
        elif op==0x20:
            target=get(2);require(target in strings and sid<=65535);strings[sid]=strings[target];sid+=1
        elif op in (0x21,0x22):
            count=get(2 if op==0x21 else 1);require(sid+count<=65536);skipped+=count;sid+=count
        elif op in (0x30,0x31,0x32):
            start=q-1;get(1);width={0x30:1,0x31:2,0x32:4}[op];length=get(width)
            require(length>=2+width and start+length<=z);q=start+length
        else:raise ValueError('unknown block type')
    raise ValueError('missing END')

def scan(b,base=0):
    for m in re.finditer(b'\x04',b):
        p=m.start()-3
        if p<0 or p+47>len(b):continue
        n=int.from_bytes(b[p:p+3],'little');h,o=struct.unpack_from('<II',b,p+4)
        if not 47<=h<=o<n<=min(len(b)-p,2*1024*1024) or h>256:continue
        lang,sep,_=b[p+46:p+h].partition(b'\0')
        if not sep or not re.fullmatch(rb'[a-zA-Z]{2,8}(?:[-;][a-zA-Z0-9]{1,8})*',lang):continue
        try:rec,strings=parse(b,p,n,h,o,lang)
        except ValueError as e:yield dict(offset=p+base,length=n,error=str(e)),{};continue
        rec['offset']+=base
        yield rec,{sid:[a+base,n,encoding] for sid,(a,n,encoding) in strings.items()}

def main():
    b=pathlib.Path(sys.argv[1]).read_bytes();main= json.loads(pathlib.Path(sys.argv[2]).read_text());forms=json.loads(pathlib.Path(sys.argv[3]).read_text())['candidates'];out=pathlib.Path(sys.argv[4]);out.mkdir(exist_ok=False)
    require(sha(b)=='6f7266ae5c789447fa0b48d1bcaaa8c3e78131abc6483c9e510986b6eee8704a')
    found=list(scan(b));per=[];index=collections.defaultdict(list)
    for v in main['volumes']:
        for f in v['files']:
            for s in f['sections']:
                a=s['offset'];z=a+s['length']
                for rec,ids in scan(b[a:z],a):
                    rec.update(ffs_guid=f['guid'],section_offset=a);per.append(rec)
                    if 'error' not in rec:index[f['guid']].append((rec,ids))
    require([(r['offset'],r['length']) for r,_ in found]==[(r['offset'],r['length']) for r in per])
    question_total=0;linked=0;ambiguous=0;no_prompt=0;associations=[]
    for f in forms:
        a=f['offset'];z=a+f['length'];p=a+4;count=0;matched=0;amb=0;zero=0
        candidates=[(r,ids) for r,ids in index[f['ffs_guid']] if r['language']=='en-US']
        while p<z:
            op,flags=b[p:p+2];n=flags&127;require(2<=n<=z-p)
            if op in (5,6,7):
                require(n>=13);prompt=int.from_bytes(b[p+2:p+4],'little');count+=1
                if not prompt:zero+=1
                else:
                    hits=sum(prompt in ids for _,ids in candidates)
                    if hits:matched+=1
                    if hits>1:amb+=1
            p+=n
        require(p==z);question_total+=count;linked+=matched;ambiguous+=amb;no_prompt+=zero
        associations.append(dict(forms_offset=a,ffs_guid=f['ffs_guid'],questions=count,prompt_id_zero=zero,english_candidates=[r['offset'] for r,_ in candidates],prompt_present_in_any_candidate=matched,prompt_present_in_multiple_candidates=amb))
    ok=[r for r in per if 'error' not in r];bad=[r for r in per if 'error' in r]
    result=dict(string_package_candidates=per,forms_associations=associations,note='No strings, settings, or variable contents exported. Package linkage by same FFS and prompt ID existence is a candidate only. SCSU strings are framed, not decoded.')
    (out/'hii-strings.json').write_text(json.dumps(result,indent=2)+'\n')
    summary=dict(candidates=len(per),fully_framed=len(ok),rejected=len(bad),languages=dict(collections.Counter(r['language'] for r in ok)),defined_ids_sum=sum(r['defined_ids'] for r in ok),forms_packages=len(forms),forms_packages_with_english_candidates=sum(bool(r['english_candidates']) for r in associations),questions=question_total,prompt_present_in_any_candidate=linked,prompt_present_in_multiple_candidates=ambiguous,prompt_id_zero=no_prompt,report_sha256=sha((out/'hii-strings.json').read_bytes()))
    (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
