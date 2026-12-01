#!/usr/bin/env python3
"""Exact-source operand checks and bounded mock payload comparisons, no PE execution."""
import ctypes as C
import hashlib, json, pathlib, struct, sys

BASE=0x09b8a640
EXPECTED='1ed20987816edd1d3c86782ec38f7a4242229333bd76fa039bc1199509b2f957'
def sha(b):return hashlib.sha256(b).hexdigest()
def need(ok):
    if not ok:raise ValueError('unexpected firmware or comparison failure')

def decode(b):
    need(sha(b)==EXPECTED)
    # Three audited ranges: allocation, initialization/table copy, and HOB creation.
    for a,z,h in [(0x3cb,0x3f5,'c1cd95d044d3d24122187df7f4d77a1c1a114fb7c18aa78d3a24c176c8a9eef8'),(0x419,0x454,'400fbd62c90750ea10bb9879a304b9952b177e9933e0fb53b46af64e292932e9'),(0x454,0x4ae,'718ef39070025ddfdd14696072d4e14152f6fc429c6e53af502ca9f66a17eca4')]:
        need(sha(b[a:z])==h)
    # Allocation uses 5*first_count + second_count (mock stable count).
    a=b[0x3cb:0x3f5];need(a[8:11]==bytes.fromhex('6bf005') and a[24:26]==bytes.fromhex('03c6'))
    factor=a[10]+1
    # E(C)X advances by row stride; fixed loop count; store one byte per iteration.
    q=b[0x419:0x454];need(q[9]==0xb9 and q[17]==0x6a)
    first=struct.unpack_from('<I',q,10)[0]-BASE;loops=q[18]
    need(q[22:27]==bytes.fromhex('8a018d4905'));stride=q[26]
    need(q[27:35]==bytes.fromhex('8804134383ee0174'))
    need(q[45]==0x6a and q[47]==0x68)
    size=q[46];start=struct.unpack_from('<I',q,48)[0]-BASE
    need(first==start+3 and loops==4 and stride==5 and size==20 and start==0x750)
    return dict(factor=factor,first=first,loops=loops,stride=stride,copy_size=size,start=start)

def main():
    b=pathlib.Path(sys.argv[1]).read_bytes();d=decode(b)
    lib=C.CDLL(str(pathlib.Path(sys.argv[2]).resolve()));f=lib.spd_hob_payload;f.argtypes=[C.POINTER(C.c_uint8),C.c_size_t,C.c_uint8,C.POINTER(C.c_uint8)];f.restype=C.c_size_t
    rows=b[d['start']:d['start']+d['copy_size']];r=(C.c_uint8*len(rows)).from_buffer_copy(rows)
    # Stable mock counts only. Pool allocation and SetMem/CopyMem succeed.
    for count in range(4,256):
        n=d['factor']*count;expected=bytearray([0xa5])*1546;expected[8:8+n]=bytes(n)
        for i in range(d['loops']):expected[8+i]=b[d['first']+i*d['stride']]
        expected[8+count:8+count+d['copy_size']]=rows
        buf=(C.c_uint8*len(expected))(*([0xa5]*len(expected)))
        actual=f(C.cast(C.byref(buf,8),C.POINTER(C.c_uint8)),n,count,r)
        need(actual==n and bytes(buf)==expected)
    print(json.dumps(dict(cases=252,decoded_operands=d,static_count4_payload_bytes=24,scope='compiled C versus decoded-operand mock of payload bytes; stable count >=4 and successful memory services; not full function, binary emulation or hardware behavior'),indent=2))
if __name__=='__main__':main()
