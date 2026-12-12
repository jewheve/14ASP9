#!/usr/bin/env python3
"""PSCN24WW RAID eligibility, result paths and output fields. Never execute firmware."""
import argparse
import json
from pathlib import Path
import subprocess

import stage57_raid_projection as projection
from setup_code_xrefs import SCAN_CODE, LengthChecker
from verify_setup_map import require
from verify_stage57_raid import DIGEST, GUI, MODULE, ROOT, VIRT, read, sha
from verify_stage57_raid_routing import check, inputs, rip

# Contiguous, half-open RVA ranges. Use the two previous reports as the
# source of the historical windows and re-decode all their starts as well.
WINDOWS = [
    (0x9a6c, 0x9ac8), (0xa43c, 0xa5fb), (0xb020, 0xb181), (0x13044, 0x13616),
    (0x168e0, 0x17287), (0x17689, 0x176bd), (0x17b76, 0x17baa), (0x17e70, 0x17ea4),
    (0x17ef4, 0x18018), (0x181e9, 0x18215), (0x1a1fa, 0x1a527), (0x1af76, 0x1aff6),
    (0x1b0dd, 0x1b112), (0x1e620, 0x1edf1), (0x1edf4, 0x20914),
    (0x20e34, 0x2139f), (0x23420, 0x239d9), (0x23f78, 0x2441b), (0x2441c, 0x24b5e), (0x24e1c, 0x2502c),
    (0x25387, 0x253aa), (0x266f8, 0x26852), (0x2fb70, 0x2fb73),
    (0x363b0, 0x36455), (0x365f8, 0x367ab),
]
PAIRS = (0x17690, 0x17b7d, 0x17e77, 0x17f79, 0x181f0, 0x1b0e4)


def native(work, library, module, pe, *, windows=WINDOWS, history=('selectors', 'routing'),
           expected_previous=2700):
    require(module['image_base'] == 0 and module['machine'] == 0x8664, 'architecture')
    path = work / 'inventory/local-only/pe' / (DIGEST + '.efi')
    text = subprocess.run(['objdump', '-dw', '-Mintel', str(path)], capture_output=True,
                          check=True, text=True, timeout=60).stdout
    all_rows = {}
    for line in text.splitlines():
        m = SCAN_CODE.match(line)
        if m:
            pc = int(m[1], 16)
            raw = bytes.fromhex(m[2])
            op = ' '.join(m[3].partition('#')[0].split())
            require(pc not in all_rows, 'duplicate instruction')
            all_rows[pc] = (raw, op)
    decoder = LengthChecker(library)

    def decode(a, b):
        require(any(s['executable'] and s['rva'] == s['file_offset'] <= a < b
                    <= s['rva'] + min(s['raw_size'], s['virtual_size'])
                    for s in module['sections']), 'executable span')
        result = {}
        for pc, (raw, _) in decoder.decode_window(module['machine'], pe[a:b], a).items():
            gnu, op = all_rows[pc]
            require(gnu == raw, f'GNU/LLVM extent {pc:#x}')
            end = pc + len(raw)
            if op.startswith(('j', 'call 0x')) and (pc, op) != (0x19f6a, 'jmp rdx'):
                require(len(raw) in (2, 5, 6) and op.split()[1].startswith('0x'), f'transfer form {pc:#x} {op}')
                disp = int.from_bytes(raw[-1 if len(raw) == 2 else -4:], 'little', signed=True)
                require(end + disp == int(op.split()[1], 16) and end + disp in all_rows,
                        f'transfer target {pc:#x}')
            result[pc] = (end, op)
        return result

    previous = set()
    for name in history:
        old = read(ROOT / 'verification' / ('stage57-raid-' + name + '.json'))
        require(old['module'] == MODULE and old['sha256'] == DIGEST, 'historical identity')
        for row in old.get('native', old)['ranges']:
            a, b = row['rva']
            rows = decode(a, b)
            require(len(rows) == row['instruction_count'] and row['pe_offset'] == a
                    and sha(pe[a:b]) == row['sha256'], 'historical window')
            previous.update(rows)
    require(len(previous) == expected_previous, 'historical union')
    code, ranges = {}, []
    for a, b in windows:
        require(not ranges or ranges[-1]['rva'][1] <= a, 'range overlap')
        rows = decode(a, b)
        code.update(rows)
        ranges.append({'rva': [a, b], 'pe_offset': a, 'sha256': sha(pe[a:b]),
                       'instruction_count': len(rows)})
    calls = {p: int(op.split()[1], 16) for p, (_, op) in code.items() if op.startswith('call 0x')}
    require(tuple(p for p, (_, op) in all_rows.items() if op == 'call 0x13044') == PAIRS,
            'shape call inventory')
    return code, {'ranges': ranges, 'instructions': len(code), 'checked_direct_calls': len(calls),
                  'relative_branches': sum(op.startswith('j') for _, op in code.values()),
                  'overlap': {'previous': len(previous), 'shared': len(previous.intersection(code)),
                              'additional': len(code.keys() - previous), 'union': len(previous.union(code))}}


def exits(code, start, epilogue, stop, expected):
    """Walk both arms, treating calls as returning. No claim of path feasibility."""
    todo, seen, incoming, returns = [start], set(), set(), set()
    while todo:
        p = todo.pop()
        if p in seen:
            continue
        require(start <= p < stop, 'edge outside body')
        seen.add(p)
        end, op = code[p]
        if op == 'ret':
            returns.add(p)
            continue
        edges = [] if op.startswith('jmp ') else [end]
        if op.startswith('j'):
            edges.append(int(op.split()[1], 16))
        if epilogue in edges:
            incoming.add(p)
        todo.extend(edges)
    require(incoming == expected and returns == {stop-1}, 'epilogue edges')
    return {'entry': hex(start), 'epilogue': hex(epilogue), 'reachable_starts': len(seen),
            'incoming_sites': [hex(p) for p in sorted(incoming)]}


def anchors(code, pe, qs):
    require([(q['value'], q['flags']) for q in qs[0x3416]['options']] ==
            [(8, 16), (13, 0), (1, 0), (2, 0), (3, 0), (11, 0), (4, 0)], 'IFR levels')
    for n, store, offset in [(0x3416, VIRT, 1), (0x109, VIRT, 3), (0x6d, GUI, 68), (0x79, GUI, 80),
                             (0x341f, VIRT, 14), (0x340f, VIRT, 15),
                             (0x341d, VIRT, 16), (0x341e, VIRT, 17)]:
        require((qs[n]['varstore'], qs[n]['byte_offset']) == (store, offset), 'field binding')
    for p in PAIRS:
        require(rip(code, pe, p-7) == 0x5a500, 'GUI base')
        check(code, p, 'call 0x13044')
        check(code, p+5, 'mov BYTE PTR [rbx+0x44],al')
        check(code, p+8, 'call 0x9a6c')
        check(code, p+13, 'movzx r11d,al')
        require(rip(code, pe, p+17) == 0x5a4a0, 'state base')
        check(code, p+24, 'cmp r11d,DWORD PTR [rax+0x338]')
    for p in (0xa43c, 0x168f9, 0x16a4d, 0x23434, 0x9a6c, 0x13058, 0x130bc, 0x1e651, 0x1ee16, 0x23f8d, 0x24e33, 0x26733):
        require(rip(code, pe, p) == 0x5a4a0, 'state root')
    require(rip(code, pe, 0x130ca) == 0x5a4e0 and rip(code, pe, 0x135ae) == 0x5a500,
            'working roots')
    # Check the call boundaries, status tests and memory identities behind the tables.
    for p, op in {
        0x9a73:'xor r8b,r8b', 0x9a76:'mov r9b,0x1', 0x9a79:'mov edx,DWORD PTR [rax+0x338]', 0x9a7f:'inc edx', 0x9a84:'jbe 0x9ac4',
        0x9a8d:'movzx eax,r9b', 0x9a91:'imul rcx,rax,0x228', 0x9ab9:'inc r9b', 0x9ac2:'jb 0x9a8d',
        0x1305f:'xor r11d,r11d', 0x13083:'mov r8d,DWORD PTR [rcx+0x350]', 0x130a0:'add rcx,0x1c',
        0x130a4:'cmp WORD PTR [rcx],r11w', 0x130ac:'lea rcx,[rcx+0x10]', 0x130b0:'cmove rax,rdx', 0x130ba:'jne 0x130a4',
        0x130d1:'movzx r14d,BYTE PTR [r8+0xa]', 0x130d6:'movzx ecx,BYTE PTR [rax+0x1]',
        0x130da:'movzx ebp,BYTE PTR [r8+0xb]', 0x131c7:'mov rsi,QWORD PTR [r8]',
        0x131cc:'xor edx,edx', 0x131ce:'mov QWORD PTR [r8],r11', 0x131d1:'call 0x1edf4',
        0x131dc:'cmp ax,r10w', 0x131e0:'jne 0x1349e', 0x131f4:'mov eax,0x32000',
        0x131fc:'mov QWORD PTR [rcx],rsi', 0x13202:'jb 0x1349e', 0x13254:'mov QWORD PTR [rcx],0x32000',
        0x132ef:'jbe 0x1347e', 0x13322:'mov QWORD PTR [rcx],rbx',
        0x13485:'cmp BYTE PTR [rax+0x3],r10b', 0x1348b:'call 0xacdc', 0x13490:'mov dil,al',
        0x134a7:'imul rbx,rbp', 0x134ca:'call 0x28908', 0x134df:'imul rdx,rcx,0x68',
        0x134ea:'mov rdx,QWORD PTR [rdx+rcx*1+0x50]', 0x13540:'jne 0x134b7', 0x13603:'mov al,dil',
        0x17f2c:'xor edi,edi', 0x17f7e:'mov BYTE PTR [rbx+0x44],al',
        0x17ffe:'movzx r9d,WORD PTR [rax+0x26]', 0x18006:'call 0x4af4',
        0x1afb1:'mov WORD PTR [rcx+0x24],dx', 0x1afc6:'movzx eax,WORD PTR [rcx+0x24]',
        0x1afd9:'call 0x4af4', 0x1afe2:'call 0xb020', 0x1afe7:'call 0x24e1c',
        0xb04b:'call 0x1edf4', 0xb058:'je 0xb089', 0xb07a:'movabs rax,0x8000000000000007',
        0xb0a1:'mov eax,0x1bfd', 0xb0ab:'je 0xb16f', 0xb0ef:'call 0x266f8',
        0xb141:'call 0x266f8', 0x26744:'jb 0x26750', 0x26757:'mov r9d,0x200',
        0x26764:'imul rcx,rdi,0x178', 0x26771:'mov rax,QWORD PTR [rdx+0x398]',
        0x267e4:'sub ax,r13w', 0x267e8:'mov WORD PTR [rbp-0x31],ax',
        0x1ee20:'mov r8d,0x1bfd', 0x1ee32:'cmp WORD PTR [rax+0x8],r8w',
        0x1ee37:'jne 0x1ee45', 0x1ee3b:'call 0x1e620', 0x1ee40:'jmp 0x20900',
        0x1e64d:'mov WORD PTR [rdx],r12w', 0x1e665:'jb 0x1e692', 0x1e688:'mov eax,0x2e',
        0x1e69e:'mov rbx,QWORD PTR [rbx+0x398]', 0x1e6aa:'cmp BYTE PTR [r14+0xa],dil',
        0x1e6b4:'cmp BYTE PTR [r14+0xb],0x2', 0x1e70c:'mov WORD PTR [r14+0x1c],r12w',
        0x1e711:'mov WORD PTR [r14+0x2c],r12w', 0x1e71a:'jb 0x1ed98', 0x1e749:'ja 0x1ed98',
        0x1e790:'mov eax,0x2a', 0x1e7c0:'call 0xb3f8', 0x1e7d0:'call 0xb3f8',
        0x1e80d:'cmovbe r8w,r15w', 0x1e812:'cmovbe r15w,bp', 0x1e904:'jne 0x1ed84',
        0x1ea01:'movzx eax,di', 0x1ea56:'jmp 0x1edb4', 0x1eaec:'je 0x1ed7b',
        0x1ec84:'mov rdx,rbx', 0x1ec8f:'imul rcx,rax,0x178', 0x1ec9d:'mov r8d,0x178',
        0x1eca3:'call 0x363b0', 0x1ecbb:'mov WORD PTR [r13+0x0],cx',
        0x1ed0a:'or WORD PTR [rbx+0x26],0x8', 0x1ed74:'call 0x24e1c', 0x1ed79:'jmp 0x1ede0',
        0x1ed91:'mov eax,0x4d', 0x1edb4:'mov eax,0x7', 0x1eddb:'mov eax,0x53',
        0x1eebd:'jae 0x208c5', 0x1ef26:'mov rax,QWORD PTR [rdx+0x398]',
        0x1ef36:'mov QWORD PTR [rbp-0x31],rax', 0x1ef9f:'mov WORD PTR [rbp-0x75],r11w',
        0x1f051:'mov r9,QWORD PTR [r12]', 0x1f064:'mov QWORD PTR [rbp-0x21],r9',
        0x1f970:'mov QWORD PTR [r12],rsi', 0x1fe91:'movzx ebx,WORD PTR [rbp-0x75]',
        0x1fec5:'je 0x207c8', 0x1fecb:'mov rbx,QWORD PTR [rbp-0x31]', 0x1fee1:'mov r13d,0x1',
        0x1fff5:'cmp QWORD PTR [rbp-0x21],r13', 0x1fff9:'jae 0x20048',
        0x200c2:'movzx eax,WORD PTR [rbx+0x24]', 0x200e0:'call 0x4af4',
        0x20118:'call 0x363b0', 0x20124:'mov r8d,0x178', 0x2012a:'imul rbx,rdi,0x178',
        0x20131:'mov rdx,QWORD PTR [rax+0x398]', 0x2013c:'call 0x363b0',
        0x2014d:'add BYTE PTR [rax+0x2d4],dil', 0x20179:'je 0x20741',
        0x2019b:'jmp 0x20900', 0x201fa:'call 0x363b0', 0x2079a:'call 0x24e1c',
        0x207c1:'call 0x23314', 0x207f7:'mov WORD PTR [rax],bx', 0x2083a:'movzx eax,di',
        0x2fb70:'xor al,al', 0x36430:'je 0x36442', 0x3643b:'call 0x365f8',
        0x3669d:'mov rax,QWORD PTR [r10]', 0x366a4:'mov QWORD PTR [r9],rax',
        0xa443:'imul r8,rcx,0x228', 0xa44a:'add r8,QWORD PTR [rax+0x390]',
        0x16911:'jae 0x17265', 0x16917:'cmp r15b,0x40', 0x1691b:'jae 0x17265',
        0x16a62:'imul r13,r15,0x178', 0x16a7b:'add r13,QWORD PTR [rax+0x398]',
        0x16b2d:'lea rdx,[rsp+0x88]', 0x16b38:'call 0xa43c',
        0x16e07:'movzx r9d,WORD PTR [r13+0x24]', 0x16e22:'mov r9,QWORD PTR [rax+r9*8+0x3dc70]',
        0x16fb0:'test BYTE PTR [r13+0x26],0x8', 0x1706c:'test BYTE PTR [r13+0x26],0x4',
        0x1a2a4:'call 0x168e0', 0x1a351:'call 0x168e0', 0x1a4f3:'call 0x168e0', 0x1a508:'call 0x168e0',
        0x21034:'call 0x1c344', 0x21060:'jne 0x21381', 0x2108e:'call 0x99a8',
        0x210b3:'jne 0x21381', 0x210ca:'jne 0x21381', 0x2115c:'mov rax,QWORD PTR [rcx+0x120]',
        0x21163:'movzx ebx,WORD PTR [rax+0x2c]', 0x21188:'mov ebp,0x25bd',
        0x21267:'call 0x23420', 0x212ce:'call 0x23420', 0x21325:'cmp cx,bp', 0x21328:'je 0x21192',
        0x23445:'mov rbx,rdx', 0x23544:'jne 0x23557', 0x23546:'mov WORD PTR [r10+0x31c],r9w',
        0x23593:'imul rdi,rax,0x178', 0x235a5:'add rdi,QWORD PTR [r10+0x398]',
        0x235af:'movzx eax,WORD PTR [rbx+0xc]', 0x235c5:'mov WORD PTR [r15+0x8],ax',
        0x24e53:'jne 0x2538b', 0x24e59:'call 0x221e4', 0x24e71:'call 0x23d30',
        0x24e9c:'call 0x2441c', 0x24ea7:'je 0x2538b', 0x24eb3:'je 0x2538b',
        0x24444:'call 0x221e4', 0x2463f:'call 0x34fc4', 0x2479b:'call 0x36458',
        0x24a13:'jae 0x24ad7', 0x24a34:'ja 0x24ad7', 0x24a3e:'je 0x24ac4',
        0x24a44:'cmp WORD PTR [r14+0x8],r15w', 0x24a5d:'call 0x23f78',
        0x24a7f:'movzx r8d,BYTE PTR [r14+0xc]', 0x24a98:'call 0x23f78',
        0x23fa5:'imul r14,r10,0x178', 0x23fb3:'mov rax,QWORD PTR [rax+0x398]',
        0x23fc4:'add r14,rax', 0x24020:'mov DWORD PTR [rdi],0x25bd',
        0x24f48:'mov r8d,0xfc00', 0x24f51:'call 0x363b0', 0x24fcd:'call 0x1c344',
        0x24fdc:'cmovne edi,r14d', 0x2538b:'mov eax,0x2',
    }.items():
        check(code, p, op)
    return {'paired_gate_calls': [hex(p) for p in PAIRS],
            'alternate': exits(code, 0x1e620, 0x1ede0, 0x1edf1,
                               {0x1e68d, 0x1e795, 0x1ea04, 0x1ed79, 0x1ed82, 0x1ed96, 0x1edb9, 0x1eddb}),
            'inner': exits(code, 0x1edf4, 0x20900, 0x20914,
                           {0x1ee40, 0x1effc, 0x1f023, 0x1f0c0, 0x1f285, 0x1f781, 0x1f7cc, 0x1f817,
                            0x1f998, 0x1fe2e, 0x20043, 0x2019b, 0x2083d, 0x2087f, 0x208c3, 0x208fb})}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('--llvm-library', type=Path, required=True)
    args = parser.parse_args()
    module, pe, qs, _ = inputs(args.work)
    code, audit = native(args.work, args.llvm_library, module, pe)
    graph = anchors(code, pe, qs)
    rows = projection.prepare(code)
    print(json.dumps({'status': 'OFFLINE_TESTED', 'interpretation': 'NEEDS_REVIEW',
                      'scope': 'Static ranges and bounded scalar fixtures. No external calls or device execution.',
                      'module': MODULE, 'sha256': DIGEST, 'native': audit, 'flow': graph,
                      'display': projection.display(rows, pe), 'import': projection.restore(rows),
                      'shape': projection.shape(rows), 'classes': projection.classes(rows),
                      'count_gate': projection.count_gate(rows),
                      'words': projection.word_cases(rows), 'boundaries': projection.boundaries(rows)}, indent=2))


if __name__ == '__main__':
    main()
