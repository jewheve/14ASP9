#!/usr/bin/env python3
"""Map PSCN24WW controller selection and RAID buffer paths. Static and synthetic only."""
import argparse
import json
from pathlib import Path
from struct import unpack_from

from stage57_raid_transfers import compile_rows, composition, splits
from verify_setup_map import require
from verify_stage57_raid import DIGEST, MODULE, sha
from verify_stage57_raid_decisions import native
from verify_stage57_raid_routing import check, inputs, rip

WINDOWS = (
    (0x1d2a, 0x1d52), (0x1ddf, 0x241c), (0x90f1, 0x918f),
    (0xb66d, 0xb705), (0xd328, 0xd53e), (0xd699, 0xda94),
    (0xe71c, 0xe84e), (0xf1d8, 0xf482), (0x10760, 0x107ea),
    (0x10c8c, 0x10e33), (0x110b0, 0x115cd), (0x115d0, 0x11a16),
    (0x1c344, 0x1c986), (0x1cbcc, 0x1cd0b), (0x20e34, 0x21055),
    (0x2441c, 0x24b5e), (0x24e1c, 0x253aa), (0x2b214, 0x2b53f),
    (0x2b540, 0x2b8c8), (0x2b8c8, 0x2ba32), (0x2c312, 0x2c35b),
    (0x2c9e6, 0x2ca7a), (0x363b0, 0x36455),
)


def decode(work, library, module, pe):
    return native(work, library, module, pe, windows=WINDOWS,
                  history=('selectors', 'routing', 'decisions', 'selection'),
                  expected_previous=10430)


# Individual evidence anchors, distinct from the full windows checked by both decoders.
OPERATIONS = {
    0x1d36: 'mov eax,DWORD PTR [rcx+0x358]', 0x1d3c: 'imul r14,rax,0x1380',
    0x1d43: 'add r14,QWORD PTR [rcx+0x360]', 0x1ddf: 'mov esi,0x1',
    0x203c: 'test BYTE PTR [rax+0x4a0],0x8', 0x2045: 'mov eax,0x1022',
    0x2050: 'mov eax,0xb000', 0x205a: 'cmp BYTE PTR [rbp-0x1e],sil',
    0x2060: 'cmp BYTE PTR [rbp-0x1f],0x8', 0x209c: 'je 0x22d6',
    0x2113: 'mov eax,0x16', 0x2118: 'mov WORD PTR [r14+0x6],ax',
    0x21ef: 'call 0xe71c', 0x2305: 'mov r10d,0x4', 0x2317: 'add rax,0x10',
    0x2358: 'movzx eax,WORD PTR [r9+rcx*8+0xe]', 0x235e: 'mov WORD PTR [r14+0x6],ax',
    0x239c: 'cmp WORD PTR [r14+0x6],0x9', 0x23da: 'call 0xd328',
    0x2400: 'mov rax,QWORD PTR [r14+0x160]', 0x2407: 'mov QWORD PTR [r14+0x188],rax',
    0x240e: 'mov rax,QWORD PTR [r14+0x150]', 0x2415: 'mov QWORD PTR [r14+0x180],rax',
    0x9149: 'imul rdi,rax,0x1380', 0x9157: 'cmp WORD PTR [rdi+0x6],0x9',
    0x915e: 'cmp WORD PTR [rdi+0x6],0x16', 0x916c: 'call 0x10c8c', 0x917b: 'call 0x2b8c8',
    0xb6ce: 'add rax,0xffffffffffffec80', 0xb6d4: 'mov QWORD PTR [r9+rcx*1+0x88],rax',
    0xd328: 'mov QWORD PTR [rsp+0x8],rcx', 0xd409: 'call 0xb184', 0xd4dc: 'call 0xb184',
    0xda7a: 'imul rdx,rax,0xc8', 0xda81: 'mov rax,QWORD PTR [rbp+0x67]',
    0xda8c: 'mov QWORD PTR [rdx+rcx*1+0x88],rax',
    0xe774: 'mov ebx,0xfc00', 0xe786: 'mov QWORD PTR [rdi+0x120],rax',
    0xe81d: 'mov ebx,0x2000', 0xe830: 'mov QWORD PTR [rdi+0x150],rax',
    0xf239: 'mov r14,QWORD PTR [rbx+0x7c0]', 0xf2e9: 'imul rdx,rax,0xc8',
    0xf314: 'mov QWORD PTR [rdx+0x88],r14', 0xf302: 'mov ebp,0x1000',
    0xf33c: 'cmp r8b,0xc', 0xf371: 'mov WORD PTR [rcx+0x98],bp',
    0xf383: 'cmp r8b,0x9', 0xf3b1: 'mov eax,0x200', 0xf3bf: 'mov WORD PTR [rcx+0x98],ax',
    0xf401: 'lea r8,[rcx+0xb0]', 0xf42f: 'mov QWORD PTR [rcx+0xa0],rax',
    0xf44d: 'mov DWORD PTR [rax+0x80],0x8', 0x107df: 'mov QWORD PTR [rbx+0x7c0],rsi',
    0x10d01: 'cmp WORD PTR [r14+0x6],ax', 0x10d0f: 'cmp BYTE PTR [r14+0xa],al',
    0x10d1c: 'cmp BYTE PTR [r14+0x9],al', 0x10d5e: 'imul rsi,rax,0x68',
    0x10e0b: 'mov QWORD PTR [rsi+0x50],rdx', 0x10e1d: 'mov WORD PTR [rsi],cx',
    0x111a3: 'movzx esi,WORD PTR [rbp+0x98]', 0x111b8: 'cmovae rsi,rax',
    0x111db: 'mov BYTE PTR [rbx],r10b', 0x111e4: 'mov BYTE PTR [rbx],0x2',
    0x1121a: 'mov DWORD PTR [rbx+0x30],eax', 0x1128f: 'call 0xf628',
    0x112b6: 'or r8w,WORD PTR [r14]', 0x11421: 'mov eax,0xe0',
    0x1159e: 'add r15,rax', 0x115a1: 'sub r13w,ax',
    0x1c69c: 'call 0x115d0', 0x1c6df: 'call 0x2b540',
    0x1cc12: 'call 0x2c108', 0x1ccdc: 'call 0x36458',
    0x1cceb: 'mov QWORD PTR [rbx+0x50],rcx', 0x1ccfd: 'mov WORD PTR [rbx],dx',
    0x20e76: 'lea r13d,[rdx+0x1]', 0x20ef7: 'lea r8d,[r13+0xf]',
    0x20f0b: 'mov r9d,0x5000', 0x20f18: 'mov rax,QWORD PTR [rdx+0x180]',
    0x20f24: 'mov rax,QWORD PTR [rdx+0x188]', 0x20f33: 'call 0x1c344',
    0x20f5f: 'jne 0x21330', 0x20f7f: 'mov rax,QWORD PTR [rcx+0x150]',
    0x21019: 'mov rax,QWORD PTR [rdx+0x120]', 0x21025: 'mov rax,QWORD PTR [rdx+0x130]',
    0x21034: 'call 0x1c344', 0x24747: 'call 0x9b80', 0x24780: 'test rbx,0x1ff',
    0x24b3b: 'shr rbx,0x9', 0x24b3f: 'mov WORD PTR [r15],bx',
    0x24e9c: 'call 0x2441c', 0x24eb3: 'je 0x2538b', 0x24eca: 'mov r14d,0x2',
    0x24f48: 'mov r8d,0xfc00', 0x24fb1: 'mov rax,QWORD PTR [rcx+0x120]',
    0x24fbd: 'mov rax,QWORD PTR [rcx+0x130]', 0x24fcd: 'call 0x1c344',
    0x2524d: 'mov r9d,0x5001', 0x25281: 'movzx r8d,r12w',
    0x252ab: 'mov rax,QWORD PTR [rcx+0x180]', 0x252b7: 'mov rax,QWORD PTR [rcx+0x188]',
    0x252c7: 'call 0x1c344', 0x2b364: 'test BYTE PTR [rdx+0x72],dil',
    0x2b3dc: 'mov BYTE PTR [rdi+0x2],bl', 0x2b440: 'cmp DWORD PTR [rdx+0x80],0x5',
    0x2b4e2: 'call 0x2ab28', 0x2b51e: 'movzx eax,bx',
    0x2b99c: 'cmp BYTE PTR [rdi+0xb],al', 0x2ba20: 'call 0x1cbcc',
    0x2c347: 'mov DWORD PTR [rax+0x80],0x5', 0x2c355: 'mov DWORD PTR [rax+0x80],edx',
    0x2ca01: 'mov DWORD PTR [rax+0x80],0x4', 0x2ca5b: 'mov eax,0x800',
    0x2ca67: 'mov eax,0x1000', 0x2ca6e: 'mov eax,0x200', 0x2ca73: 'mov WORD PTR [rcx+0x98],ax',
}


def anchors(code, pe):
    for pc, op in OPERATIONS.items():
        check(code, pc, op)
    for addr, sites in ((0x5a4a0, (0x1d2a, 0x202c, 0x911f, 0xda44, 0xf2dc, 0x10cc8,
                                  0x11615, 0x1cc3e, 0x20e86, 0x24e33, 0x2b5a0)),
                        (0x5a4b8, (0xf2f7, 0x10d43, 0x10dfa, 0x1165b, 0x1c63b, 0x1cce1,
                                  0x20eba, 0x24f21, 0x2b5da, 0x2b9b4))):
        require(all(rip(code, pe, p) == addr for p in sites), 'root binding')
    data = []
    for site, addr, symbol in ((0x1c383, 0x3ded8, 'RCB_DoDiskIo'),
                               (0x1171e, 0x3bf08, 'RCB_NVME_DoIoOnly'),
                               (0x2b56e, 0x40e68, 'RCB_AHCI_DoIoOnly')):
        raw = symbol.encode()+b'\0'
        require(rip(code, pe, site) == addr and pe[addr:addr+len(raw)] == raw, 'label')
        data.append(dict(rva=addr, length=len(raw), sha256=sha(raw), label=symbol))
    base = rip(code, pe, 0x22f3)
    table = [unpack_from('<HH4xB5xH', pe, base+i*16) for i in range(4)]
    require(base == 0x389f0 and table == [(0x1022, i, 15, 9) for i in
            (0x7905, 0x7916, 0x7917, 0x43bd)], 'context table')
    data.append(dict(rva=base, length=64, sha256=sha(pe[base:base+64])))
    return {'anchors': len(OPERATIONS), 'data': data, 'context_table': table}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('--llvm-library', type=Path, required=True)
    args = parser.parse_args()
    m, pe, _, _ = inputs(args.work)
    code, audit = decode(args.work, args.llvm_library, m, pe)
    rows = compile_rows(code)
    print(json.dumps({'status': 'OFFLINE_TESTED', 'interpretation': 'NEEDS_REVIEW',
                      'scope': 'Fixed RAID windows, modes 1 and 2. Lower calls are synthetic.',
                      'module': MODULE, 'sha256': DIGEST, 'native': audit,
                      'bindings': anchors(code, pe), 'splitters': splits(rows),
                      'composition': composition(rows)}, indent=2))


if __name__ == '__main__':
    main()
