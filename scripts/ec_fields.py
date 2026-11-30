#!/usr/bin/env python3
"""Extract only the observed ERAM AML Field list; not a general AML parser."""
import hashlib, json, pathlib, re, sys
b=pathlib.Path(sys.argv[1]).read_bytes()
assert hashlib.sha256(b).hexdigest()=='6f7266ae5c789447fa0b48d1bcaaa8c3e78131abc6483c9e510986b6eee8704a'
d=b[17909224:17983027]
assert d[:4]==b'DSDT' and int.from_bytes(d[4:8],'little')==len(d) and sum(d)%256==0
assert hashlib.sha256(d).hexdigest()=='83232306a6e40c4c58d38dc968653b70c113afe9ff1457ca7c411bba034dc7fa'
assert d[0x50c6:0x50d9]==bytes.fromhex('5b82881d064543305f085f4849440c41d00c09')
assert d[0x523e:0x524c]==bytes.fromhex('5b804552414d000c0023ecfe0aff')
assert d[0x524c:0x524e]==b'\x5b\x81'
def pkg(p):
    c=d[p]; n=c>>6
    return ((c&63) if not n else (c&15)|sum(d[p+i+1]<<(4+8*i) for i in range(n))),n+1
p=0x524e;length,k=pkg(p);end=p+length;p+=k
assert d[p:p+5]==b'ERAM\x11';p+=5
bit=0;fields=[]
while p<end:
    if d[p]==0:
        n,k=pkg(p+1);p+=1+k;bit+=n
    else:
        name=d[p:p+4];assert re.fullmatch(rb'[A-Z_][A-Z0-9_]{3}',name)
        n,k=pkg(p+4);assert n>0
        fields.append(dict(name=name.decode(),aml_offset=p,bit_offset=bit,bit_width=n))
        p+=4+k;bit+=n
assert p==end and bit==2016 and len(fields)==212
assert bit<=255*8
print(json.dumps(dict(dsdt_offset=17909224,device='EC0_',hid='PNP0C09',region='ERAM',space='SystemMemory',base='0xfeec2300',length_bytes=255,field_flags='0x11',field_end=end,fields=fields,unassigned_trailing_bits=255*8-bit),indent=2))
