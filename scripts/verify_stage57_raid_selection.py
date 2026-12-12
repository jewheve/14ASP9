#!/usr/bin/env python3
"""Tie the PSCN24WW Apply and size controls to slot, compatibility and output decisions."""
import argparse
from collections import Counter
from itertools import product
import json
from pathlib import Path
from struct import unpack_from

from stage57_raid_cells import B, D, G, MASK, P, S, STACK, T, V, VALUE, Cells, prepare
from verify_setup_map import require
from verify_stage57_raid import DIGEST, GUI, MODULE, PHYS, VIRT
from verify_stage57_raid_decisions import native
from verify_stage57_raid_routing import check, inputs, rip

WINDOWS = [
    (0x673, 0x6f5), (0x824, 0x8b7), (0x1480, 0x1ed2), (0x23d7, 0x241c),
    (0x99a8, 0x9a6a),
    (0xa43c, 0xa5fb), (0xa960, 0xac4c), (0xacdc, 0xb01f), (0xb184, 0xb225), (0xd328, 0xd500),
    (0x123ac, 0x12ba5), (0x13044, 0x13758), (0x13e0c, 0x13e9c),
    (0x1547c, 0x15615), (0x17288, 0x1781b),
    (0x1791c, 0x17ab5), (0x17c08, 0x17ca9), (0x17cac, 0x17ef4),
    (0x180a8, 0x18299), (0x18304, 0x183cc), (0x19a40, 0x19c12), (0x19d35, 0x19d3c),
    (0x19f3d, 0x19fa3), (0x1a055, 0x1a168), (0x1a1b0, 0x1a1d6),
    (0x1a867, 0x1a874), (0x1af63, 0x1af76), (0x1aff6, 0x1b307), (0x1c344, 0x1c986),
    (0x20e34, 0x21192), (0x23420, 0x23557), (0x24e1c, 0x253aa),
    (0x28908, 0x28998), (0x2fb70, 0x2fb73), (0x34f94, 0x34fc2),
    (0x34fc4, 0x34feb), (0x35a40, 0x35a8c), (0x36390, 0x3639a),
    (0x36458, 0x364d8), (0x36588, 0x365f8), (0x367e8, 0x368c3),
]
DISPATCH = {0x3410: 0x19f90, 0x3412: 0x1a1b0, 0x3419: 0x1a1c3, 0x3414: 0x1a0af, 0x3417: 0x1a0f0, 0x3418: 0x1a055,
            0x341a: 0x1af63, 0x341b: 0x1af63, 0x341c: 0x1af63}
UNITS = {1: 1000, 2: 10**6, 3: 10**9, 4: 10**12}


def decode(work, library, module, pe):
    return native(work, library, module, pe, windows=WINDOWS,
                  history=('selectors', 'routing', 'decisions'), expected_previous=7373)


def catalog(pe, qs, conditions):
    targets = {}
    for n in range(0x3400, 0x3429):
        i = pe[0x1b3e4+n-0x3400]
        require(i < 20, 'dispatch index')
        targets[n] = unpack_from('<I', pe, 0x1b394+4*i)[0]
    require(all(targets[n] == t for n, t in DISPATCH.items()) and 0x3418 not in qs
            and [n for n, t in targets.items() if t == 0x1af63] == [0x341a, 0x341b, 0x341c],
            'selection dispatch')
    for n, offset in ((0x3414, 346), (0x3417, 4), (0x103, 6), (0x109, 3),
                      (0x73, 74), (0x74, 75), (0x75, 76), (0x76, 77), (0x78, 79), (0x79, 80)):
        q = qs[n]
        require((q['varstore'], q['byte_offset'], q['width_bytes']) ==
                (GUI if n < 0x100 else VIRT, offset, 8 if n == 0x3414 else 1), 'binding')
    for n in (0x3410, 0x3412, 0x3419, 0x3414, 0x3417, 0x341a, 0x341b, 0x341c):
        require(qs[n]['question_flags'] == 4, 'callback flag')
    q, unit = qs[0x3414], qs[0x3417]
    option, = unit['options']
    require(q['range'] == [0, MASK, 0] and unit['range'] == [2, 2, 0]
            and option['value'] == 2 and option['flags'] == 0 and option['label'] == 'MB (MegaBytes)',
            'size and unit')
    require(q['range'] == list(unpack_from('<QQQ', pe, q['offset']-0xe06440+14))
            and list(pe[unit['offset']-0xe06440+14:unit['offset']-0xe06440+17]) == unit['range'],
            'encoded limits')

    def predicates(item, expected):
        actual = [(conditions[c]['kind'], [t[1:] for t in conditions[c]['expression']])
                  for c in item['conditions']]
        require(actual == [(kind, [['EqIdVal', [n, value]]]) for kind, n, value in expected],
                'IFR predicates')

    suppressed = 'SuppressIf'
    common = [(suppressed, 0x76, 0), (suppressed, 0x109, 3), ('GrayOutIf', 0x78, 0)]
    predicates(q, common)
    predicates(unit, common)
    predicates(option, common + [(suppressed, 0x103, 0)])
    for n in (0x341a, 0x341b, 0x341c):
        require(qs[n]['reference']['form_candidates'] == [q['form']], 'Apply destination')
        predicates(qs[n], [(suppressed, 0x75, 0), (suppressed, 0x73, 1)])
    families = range(0x5000, 0x5600, 0x100)
    for base, i in product(families, range(32)):
        item = qs[base+i]
        require(item['varstore'] == PHYS and item['kind'] == 'CheckBox'
                and item['byte_offset'] == 0x84+i, 'selection aliases')
        require(item['question_flags'] == 4 and item['form'] == qs[base]['form'], 'disk callback')
    for i in range(32):
        q = qs[0x5600+i]
        require(q['varstore'] == VIRT and q['byte_offset'] == 0x52+i and q['kind'] == 'CheckBox'
                and q['question_flags'] == 4, 'virtual selection')
    require(qs[0x5300]['form'] == qs[0x341a]['form'] == qs[0x341c]['form']
            and qs[0x5200]['form'] == qs[0x341b]['form'], 'Apply forms')
    return {'targets': {hex(n): hex(targets[n]) for n in DISPATCH},
            'physical_checkboxes': 192, 'virtual_checkboxes': 32, 'shared_positions': 32, 'positions_in_initialized_scan': 22,
            'unit_options': [2], 'dispatch_without_question': '0x3418'}


def anchors(code, pe):
    for root, sites in {
        0x5a4a0: (0x673, 0x6c2, 0x6d3, 0x835, 0x884, 0x895, 0x199e, 0x19fe, 0x1abe,
                  0x1eb4, 0x12469, 0x17409, 0x174ee, 0x2890c, 0x21179, 0x24e33),
        0x5a510: (0x12470, 0x17461), 0x5a500: (0x17689, 0x176f8, 0x18269),
        0x5a4e0: (0x17292, 0x17514, 0x17cbc, 0x18160, 0x1a0b5, 0x1a0d5, 0x1a0f6, 0x1a152),
    }.items():
        require(all(rip(code, pe, pc) == root for pc in sites), 'root binding')
    for pc in (0x67a, 0x83c):
        check(code, pc, 'mov DWORD PTR [rax+0x338],0x30')
    for pc in (0x6c9, 0x88b):
        check(code, pc, 'mov DWORD PTR [rax+0x34c],0x16')
        check(code, pc+17, 'mov DWORD PTR [rax+0x350],0x16')
    for pc, offset, stride, slots in ((0x1990, 0x390, 0x228, 64), (0x19f0, 0x398, 0x178, 64),
                                      (0x1ab0, 0x380, 0x68, 32)):
        check(code, pc-9, f'cmp QWORD PTR [rax+{offset:#x}],r13')
        check(code, pc, f'mov r14d,{stride*slots:#x}')
        check(code, pc+6, 'mov ecx,r14d')
        check(code, pc+9, 'call 0x34fc4')
        check(code, pc+32, f'mov QWORD PTR [rcx+{offset:#x}],rax')
    operations = {
        0x23da:'call 0xd328', 0x23e2:'js 0x21f9', 0x2400:'mov rax,QWORD PTR [r14+0x160]',
        0x2407:'mov QWORD PTR [r14+0x188],rax', 0x240e:'mov rax,QWORD PTR [r14+0x150]',
        0x2415:'mov QWORD PTR [r14+0x180],rax', 0xd3ed:'mov ebx,0xfc00',
        0xd3fb:'lea r8,[rcx+0x130]', 0xd409:'call 0xb184', 0xd415:'mov QWORD PTR [rcx+0x120],rax',
        0xd4c0:'mov edi,0x2000', 0xd4ce:'lea r8,[rcx+0x160]', 0xd4dc:'call 0xb184',
        0xd4e5:'mov QWORD PTR [rcx+0x150],rax', 0xb1e0:'call QWORD PTR [rcx+0x58]',
        0xb20e:'call QWORD PTR [rbx+0x48]', 0x99c2:'mov QWORD PTR [r8],rdi',
        0x9a4f:'xor QWORD PTR [rsi],rax', 0x365e3:'call 0x367f0',
        0x1a1b9:'call 0x18304', 0x1a1cc:'call 0x18304', 0x1834a:'mov BYTE PTR [r8+r9*1+0x44],bl',
        0x18371:'mov BYTE PTR [r8+r9*1+0x44],bl', 0x18399:'call 0x13e0c', 0x1839e:'call 0x13618',
        0x1a86e:'ja 0x1aff6', 0x1b0d8:'call 0x13618', 0x1b0e4:'call 0x13044',
        0x1b157:'call 0x183cc', 0x1c363:'xor eax,eax', 0x1c369:'movzx ebx,ax', 0x1c370:'mov eax,0x2',
        0x1c36c:'movzx r14d,dx', 0x1c375:'movzx edi,cx',
        0x1c39f:'movzx r13d,ax', 0x1c3f6:'mov r12,QWORD PTR [rsp+0xb0]',
        0x1c411:'mov rsi,QWORD PTR [rsp+0xb8]', 0x1c96b:'movzx eax,bx',
        0x1c69c:'call 0x115d0', 0x1c6df:'call 0x2b540', 0x1c6f0:'add r13w,r12w',
        0x20f0b:'mov r9d,0x5000', 0x20f89:'movzx edi,WORD PTR [rax+0x20c]',
        0x20f90:'mov ebx,DWORD PTR [rax+0x208]', 0x20f96:'shr di,0x9',
        0x24f2b:'je 0x25002', 0x24f3b:'je 0x25002', 0x24f48:'mov r8d,0xfc00',
        0x24f51:'call 0x363b0', 0x24f93:'cmova r9,rax', 0x24fc4:'movzx ecx,r14w',
        0x252be:'movzx ecx,r14w', 0x25241:'call 0x99a8', 0x2524d:'mov r9d,0x5001', 0x2527e:'mov QWORD PTR [r8],rax',
        0x14b3:'xor r13d,r13d', 0x1ebb:'mov WORD PTR [rax+0x31c],r13w',
        0x34fca:'mov rdx,rcx', 0x34fd0:'call 0x34f94', 0x34fa9:'call QWORD PTR [rax+0x40]',
        0x34fb6:'cmovs rcx,rdx', 0x34fd8:'je 0x34fe5', 0x34fe0:'call 0x36458',
        0x364c8:'call 0x367e8', 0x367e8:'xor r8d,r8d', 0x36833:'call 0x35a40',
        0x35a87:'jmp 0x36390', 0x36396:'shl rax,cl', 0x3684c:'mov QWORD PTR [rdx],rax',
        0x36889:'mov DWORD PTR [rdx],ecx', 0x3689f:'mov BYTE PTR [rdx],bpl',
        0x19a7d:'mov rbx,rdx', 0x19a88:'movzx esi,r8w', 0x19bba:'xor r13d,r13d',
        0x19bf2:'mov rdx,rsi', 0x19f3d:'add edx,0xffffcc00', 0x19f43:'cmp edx,0x28',
        0x19f56:'movzx eax,BYTE PTR [r14+rax*1+0x1b3e4]',
        0x19f5f:'mov edx,DWORD PTR [r14+rax*4+0x1b394]', 0x19f6a:'jmp rdx',
        0x19f99:'call 0x180a8', 0x180e2:'call 0x123ac', 0x18169:'mov DWORD PTR [rax+0x1],0x2020001',
        0x18191:'call 0x1791c', 0x18290:'mov BYTE PTR [rax+0x4f],0x0',
        0x1244c:'lea r9d,[r13+0x2]', 0x12450:'lea r10d,[r13+0x5]',
        0x12477:'mov rcx,QWORD PTR [rax+0x380]', 0x1247e:'mov rax,QWORD PTR [rcx+r14*1+0x50]',
        0x12486:'je 0x12592', 0x1248c:'mov r8d,DWORD PTR [rax+0x80]',
        0x12b73:'add r14,0x68', 0x12b86:'mov ecx,DWORD PTR [rax+0x34c]', 0x12b9f:'jb 0x1245c',
        0x1348b:'call 0xacdc', 0x134ca:'call 0x28908', 0x134ea:'mov rdx,QWORD PTR [rdx+rcx*1+0x50]',
        0x134ef:'mov ecx,DWORD PTR [rdx+0x80]', 0x135d2:'mov BYTE PTR [rax+0x50],r8b',
        0x1a092:'mov BYTE PTR [rax+0x3],cl', 0x1a0e6:'call 0x17cac', 0x1af6c:'call 0x173ec',
        0x17647:'call 0x1edf4', 0x17d22:'call 0x1edf4', 0x131d1:'call 0x1edf4',
        0x174d6:'mov WORD PTR [rcx+rbp*1+0x1c],ax', 0x17690:'call 0x13044',
        0x17e77:'call 0x13044', 0x176ff:'mov BYTE PTR [rax+0x4f],r12b',
        0x20e76:'lea r13d,[rdx+0x1]', 0x20f33:'call 0x1c344', 0x20f5f:'jne 0x21330',
        0x20fcd:'call 0x36458', 0x20fd9:'mov r8b,0xa5', 0x20fef:'call 0x36588',
        0x21019:'mov rax,QWORD PTR [rdx+0x120]', 0x21034:'call 0x1c344', 0x21060:'jne 0x21381',
        0x2116a:'mov eax,DWORD PTR [rax+0x30]', 0x23546:'mov WORD PTR [r10+0x31c],r9w',
        0x24e4b:'cmp WORD PTR [rbx+0x31c],r13w', 0x24e53:'jne 0x2538b',
        0x24eca:'mov r14d,0x2', 0x24fcd:'call 0x1c344', 0x24ffa:'jb 0x24edd',
        0x25008:'mov DWORD PTR [rsp+0x78],edi', 0x2501c:'call QWORD PTR [rax+0x48]',
        0x25027:'call 0x23cc8', 0x2506d:'shl edx,0x9', 0x25077:'mov DWORD PTR [rcx+0xc],edx',
        0x251a9:'cmova rdx,rax', 0x25218:'add QWORD PTR [rax+0x30],r12',
        0x252c7:'call 0x1c344', 0x252ee:'jb 0x25044', 0x252f4:'mov DWORD PTR [rsp+0x78],edi',
        0x25369:'jb 0x2530a', 0x2536b:'mov edi,DWORD PTR [rsp+0x78]', 0x25379:'call 0x23e38',
    }
    for pc, op in operations.items():
        check(code, pc, op)
    require(rip(code, pe, 0x19f4f) == 0, 'dispatch base')
    require(not any(op.startswith(('mov r13', 'lea r13', 'add r13', 'inc r13', 'sub r13'))
                    for p, (_, op) in code.items() if 0x14b6 <= p < 0x1ebb), 'initial zero source')
    return {'initialized_limits': {'0x338': 48, '0x34c': 22, '0x350': 22},
            'fresh_allocation_slots': {'D': 64, 'B': 64, 'T': 32},
            'probe_sites': ['0x131d1', '0x17647', '0x17d22']}


def selection(rows):
    # Source code 5 is a byte in P. It is distinct from native class 5.
    for cls in (*range(256), 0xffffffff, 0x108):
        c = Cells(rows)
        c.reg.update(rdx=P, rbx=3, r8=cls, r9=2, r10=5)
        c.put(P+0x187, 99, 1)
        c.run(0x124ac, (0x1250c, 0x1259f, 0x125d3))
        require(c.get(P+0x187, 1) == {1:2, 2:1, 3:2, 4:1, 5:4, 8:5}.get(cls, 99),
                'class to P')
    cases = Counter()
    patterns = [(), (0, 2, 21, 22, 31), (1, 4, 6), tuple(range(32)), *((i,) for i in range(32))]
    for indexes, level, special in product(patterns, (1, 2, 3, 4, 8, 11, 13), (False, True)):
        c = Cells(rows)
        c.capacity = 0x32001
        c.put(V+1, level, 1)
        c.put(V+4, 2, 1)
        c.put(D+0x10, 0xdead, 2)
        c.put(D+0x170, 0x5544, 2)
        for i in range(32):
            c.put(P+0x84+i, 1 if i in indexes else 2, 1)
            c.put(P+0x184+i, 5 if special and i%2 else 4, 1)
            c.put(T+0x68*i, i+1, 2)
        c.run(0x1af63, (0x19c8e,))
        chosen = [i for i in indexes if i < 22]
        count = len(chosen)
        words = [c.get(D+0x1c+i*16, 2) for i in range(22)]
        require(words == [i+1 for i in chosen]+[0]*(22-count) and not c.get(D+0x10, 2)
                and c.get(D+0x170, 2) == 0x5544, 'selection order and extent')
        dims = ((0, 0) if not count else (count, 1) if level in (1, 8) else
                (1, count) if level in (2, 3, 11) else (count//2, 2) if level == 4 else (1, 1))
        require((c.get(D+10, 1), c.get(D+11, 1)) == dims, 'selection shape')
        require((0x17647 in c.calls) == bool(count), 'selection probe')
        if count:
            tag = 3 if special and any(i%2 for i in chosen) else 1
            require(c.get(V+14, 2) == tag*0x101 and c.get(G+79, 1) == int(level != 13)
                    and c.get(V+5, 4) == 0x101, 'selection flags')
        cases['apply'] += 1
    for action, inner, gate, used, key, preset in product(
            range(3), (1, 7), (0, 1), (47, 48), (0, 1, 22, 23), (0, 10**9)):
        c = Cells(rows)
        c.reg['rbx'] = action
        c.capacity = 0x32001
        c.results.update({0x13044:gate, 0x9a6c:used, 0x1edf4:inner})
        c.put(V+0x152, preset)
        c.put(V+4, 2, 1)
        c.put(V+1, 1, 1)
        c.put(P+0x84, 1, 1)
        c.put(T, key, 2)
        c.run(0x1af63, (0x19c8e,))
        valid = 1 <= key <= 22
        active = action == 0 and valid
        require((0x1af6c in c.calls) == (action == 0)
                and (0x17647 in c.calls) == (active and preset == 0)
                and (0x17690 in c.calls) == active, 'Apply call gates')
        if active:
            raw = preset or (c.capacity << 9)
            accept = gate and used < 48
            require(c.get(D) == raw >> 9 and c.get(V+0x152) == (raw if accept else 0)
                    and c.get(V+0x15a) == (raw+999999)//10**6, 'Apply size result')
        elif action == 0:
            require(c.reg['rax'] == 0x2a, 'first key exit')
        cases['apply_gates'] += 1
    return {'class_inputs': 258, **cases}


def sizes(rows):
    totals = Counter()
    for unit, flags, action in product(range(256), range(8), range(3)):
        c = Cells(rows)
        c.reg.update(rbx=action, rdi=VALUE)
        c.put(V+4, unit, 1)
        for i in range(3):
            c.put(V+6+i, (flags >> i) & 1, 1)
        c.put(V+0x152, 104857600)
        c.put(VALUE, 2, 1)
        c.run(0x1a0f0, (0x19c8e,))
        fallback = (unit in (1, 2) and not flags & 1 or unit == 3 and not flags & 2
                    or unit == 4 and not flags & 4)
        out = 2 if action != 2 else (3 if unit == 4 else 2) if fallback else unit
        require(c.get(V+4, 1) == out and c.get(VALUE, 1) == out
                and (0x1a134 in c.calls) == (action == 2 and fallback)
                and (0x1a15e in c.calls) == (action < 2)
                and c.get(V+6, 1) == int(bool(flags & 1) or (action == 2 and unit in (1, 2))),
                'unit callback')
        totals['unit_actions'] += 1
    for unit in (0, 1, 2, 3, 4, 5, 255):
        scale = UNITS.get(unit, 1)
        values = sorted({0, 1, 511, 512, 513, 104857600, MASK, MASK//scale, (MASK//scale+1) & MASK,
                         *[(k*scale+i) & MASK for k in (1, 2, 105, MASK//scale) for i in (-1, 0, 1)],
                         (MASK-scale+1) & MASK, (MASK-scale+2) & MASK})
        for value in values:
            c = Cells(rows)
            c.put(V+4, unit, 1)
            c.put(V+0x152, value)
            c.run(0x17288)
            require(c.get(V+0x15a) == ((value+scale-1) & MASK)//scale, 'display division')
            totals['display'] += 1
        for action, value, key in product(range(3), values, (0, 1, 22, 23)):
            c = Cells(rows)
            c.reg.update(rbx=action, rdi=VALUE)
            c.capacity = 0x32001
            c.put(V+4, unit, 1)
            c.put(D+0x1c, key, 2)
            c.put(VALUE, value)
            c.put(V+0x15a, 77)
            c.run(0x1a0af, (0x19c8e,))
            valid = 1 <= key <= 22
            if action == 2:
                require(c.get(VALUE) == 77 and 0x1a0e6 not in c.calls, 'numeric retrieval')
            elif not value and not valid:
                require(c.reg['rax'] == 0x2a and 0x17e77 not in c.calls, 'invalid initial key')
            else:
                raw = (value*scale & MASK) if value else c.capacity << 9
                require((0x17d22 in c.calls) == (value == 0) and c.get(V+0x152) == raw
                        and c.get(V+0x15a) == (value or raw//scale)
                        and c.get(D) == (raw >> 9 if valid else 0), 'numeric conversion')
            totals['numeric_actions'] += 1
        for status, gate, used, value, capacity in product(
                (0, 1, 2, 0x10001), (0, 1), (47, 48), (0, 1), (0, 0x32001, 1 << 55, MASK)):
            c = Cells(rows)
            c.results.update({0x1edf4: status, 0x13044: gate, 0x9a6c: used})
            c.capacity = capacity
            c.put(V+4, unit, 1)
            c.put(D+0x1c, 1, 2)
            c.put(V+0x15a, value)
            c.run(0x17cac)
            raw = value*scale if value else ((capacity << 9) & MASK) if status & 65535 == 1 else 0
            accept = gate and used < 48
            require(c.get(D) == raw >> 9 and c.get(V+0x152) == (raw if accept else 0)
                    and c.get(V+0x15a) == ((value or raw//scale) if accept else 0), 'numeric veto')
            totals['numeric_gates'] += 1
        minimum = 0x32000
        limits = (0, minimum-1, minimum, minimum+1, 1 << 55, MASK-1, MASK)
        for status, saved, capacity in product((0, 1, 7, 65537), limits, limits):
            c = Cells(rows)
            c.capacity = capacity
            c.results[0x1edf4] = status
            c.reg.update(r8=D, rdi=1)
            c.put(V+4, unit, 1)
            c.put(D, saved)
            c.put(V+0x152, 77)
            c.put(V+0x15a, 88)
            end = c.run(0x131c7, (0x1347e, 0x1349e))
            ok = status & 65535 == 1 and capacity >= minimum
            expect = min(capacity, max(saved, minimum)) if ok else saved if status & 65535 == 1 else capacity
            require((end == 0x1347e) == ok and c.get(D) == expect, 'size clamp')
            shown, raw = 88, 77
            if ok and saved != expect:
                shown = ((((expect << 9) & MASK)+scale-1) & MASK)//scale
                if unit in UNITS:
                    raw = (shown*scale) & MASK
            require(c.get(V+0x15a) == shown and c.get(V+0x152) == raw, 'clamp units')
            totals['clamp'] += 1
    return dict(totals)


# A descriptor fixture is (type, dimensions, raw keys, link, skip flag, state).
def slot(keys, kind=0x1bf6, link=0, skip=0, state=0x200):
    return kind, (len(keys), 1), keys, link, skip, state


def compare_slots(rows, request, existing, keys, selected, stage):
    """Compare independent set rules with the projected nested instruction loops."""
    slots = [request, *existing]
    c = Cells(rows, n=len(slots), slots=len(keys))
    for i, key in enumerate(keys):
        c.put(T+i*0x68, key, 2)
    for i, (kind, dims, words, link, skip, state) in enumerate(slots):
        d, b = D+i*0x228, B+i*0x178
        c.put(d+8, kind, 2)
        c.put(d+10, dims[0], 1)
        c.put(d+11, dims[1], 1)
        c.put(d+12, link, 1)
        c.put(b+0x18, state, 2)
        c.put(b+0x22, skip, 2)
        for j, word in enumerate(words):
            c.put(d+0x1c+16*j, word, 2)

    def mapped(word):
        return keys.index(word) if word in keys else len(keys)

    # Only the indicated type and dimension combinations occur in the fixtures.
    def level(record):
        return {0x1bf6: 1, 0x1bf7: 8, 0x1bfb: 13, 0x1bf9: 10, 0: 0}[record[0]]

    effective = []
    for i, record in enumerate(existing, 1):
        link, skip = record[3:5]
        if not skip:
            linked = 0 < link < len(slots)
            effective.append((slots[link] if linked else record, linked))

    sets = [{mapped(w) for w in rec[2]} for rec, _ in effective]
    flags = {i for i in range(len(keys))
             if len({level(rec) for (rec, _), group in zip(effective, sets) if i in group}) > 1}
    # A single ordered sweep. A later change does not revisit earlier groups.
    for group in sets:
        if group & flags or len(keys) in group:
            flags |= group - {len(keys)}
    if stage == 'conflict':
        c.reg['rcx'] = selected
        c.run(0xa960)
        require(c.reg['rax'] & 255 == int(selected in flags), 'ordered conflict')
        return selected in flags

    def compatible(index):
        if index in flags:
            return False
        first = next((level(rec) for rec in existing if index in map(mapped, rec[2])), 0)
        if first != level(request):
            return False
        return all((linked or rec[5] == 0x200) and rec[:2] == request[:2]
                   and set(request[2]) <= set(rec[2])
                   for (rec, linked), group in zip(effective, sets) if index in group)

    wanted = all(compatible(mapped(word)) for word in request[2])
    c.run(0xacdc)
    require(c.reg['rax'] & 255 == int(wanted), 'compatibility result')
    return wanted


def compatibility(rows):
    totals = Counter()
    keys = (1, 2, 3)
    # Explicitly challenge set vs multiset, missing first hit, linked substitution
    # and an ignored first match. A zero-dimensional request bypasses the loop.
    for request, candidates, expected in [
            (slot(()), [], True), (slot((1,)), [], False),
            (slot((1, 1)), [slot((1, 2))], True),
            (slot((1, 2)), [slot((1, 1))], False),
            (slot((1, 2)), [slot((2, 1))], True),
            (slot((1,)), [slot((1,), skip=1, state=0)], True),
            (slot((1,)), [slot((1,), kind=0x1bf7, skip=1), slot((1,))], False),
            (slot((1,)), [slot((1,), state=0x201)], False),
            (slot((1,)), [slot((1,), link=1, state=0x201)], True)]:
        require(compare_slots(rows, request, candidates, keys, 0, 'override') == expected,
                'fixture witness')
        totals['witnesses'] += 1
    for requested, words, kind, link, skip, state in product(
            ((1,), (3,), (1, 1), (1, 2)), ((1,), (2,), (2, 1), (1, 2), (1, 3)),
            (0x1bf6, 0x1bf7), (0, 1, 2, 3), (0, 1), (0, 0x200, 0x201)):
        existing = [slot(words, kind, link, skip, state), slot((1, 2))]
        passed = compare_slots(rows, slot(requested), existing, keys, 0, 'override')
        totals['override'] += 1
        totals['override_true'] += int(passed)
    # A missing key in the last group seeds a late conflict. Reversing the
    # groups reaches the third key in the same sweep.
    chain = [slot((3, 2)), slot((2, 1)), slot((1, 4))]
    for existing, expected in [(chain, False), (chain[::-1], True)]:
        require(compare_slots(rows, slot(()), existing, keys, 2, 'conflict') == expected,
                'one-pass witness')
        totals['order_witnesses'] += 1
    for left, right, kind, link, skip, selected in product(
            ((1,), (1, 2), (1, 4)), ((1,), (2,), (2, 3)), (0x1bf6, 0x1bf7, 0x1bfb),
            (0, 1, 2, 3), (0, 1), range(3)):
        existing = [slot(left, link=link, skip=skip), slot(right, kind)]
        compare_slots(rows, slot(()), existing, keys, selected, 'conflict')
        totals['conflict'] += 1
    return dict(totals)


def output(rows):
    counts = Counter()
    c = Cells(rows)
    for size, old in product((0, 1, 0xfbff, 0xfc00, 0xfc01, 0xffffffff), (0, 1, 9)):
        c.reg.update(rax=size, r13=1)
        c.put(S+0x31c, old, 2)
        c.run(0x21171, (0x21188,))
        require(c.get(S+0x31c, 2) == (1 if size > 0xfc00 else old), 'input gate')
        counts['input_length'] += 1
    c.budget = 600000
    c.reg['r15'] = 0xfffd
    for state in range(65536):
        for start, stop, skip in ((0x24ef4, 0x24f02, 0x24fec), (0x25169, 0x25177, 0x252da)):
            c.reg['rdx'] = state
            require((c.run(start, (stop, skip)) == skip) == (state in (4, 6)), 'state filter')
            counts['state_sites'] += 1
    for first, second, enabled, finish in product((0, 1, 2, 65536), (0, 1, 7, 65536),
                                                 (0, 1), (0, 1, 2, 7, 65535, 65537)):
        c = Cells(rows)
        c.reg.update(rax=first, rdi=1, r14=2, r8=S, r12=1)
        c.run(0x24fd9, (0x24fe0,))
        c.reg['rax'] = second
        c.run(0x252d3, (0x252da,))
        c.put(S+0x442, enabled, 2)
        c.results[0x23e38] = finish
        c.run(0x2536f, (0x25389,))
        result = 2 if (first | second) & 65535 else 1
        if enabled and finish & 65535 != 1:
            result = finish & 65535
        require(c.reg['rax'] == result, 'output result')
        counts['result'] += 1
    for initial, count, present, serial in product(
            (0, 0x57ff, 0x5800, 0x5fff, 0x6000, 0x6001, MASK),
            (0, 1, 2, 0x800, 0x801, 0xffff), (0, 1), (0, MASK)):
        c = Cells(rows)
        c.reg.update(r10=T, rdx=0, rdi=0x5800, r12=1)
        c.put(T, present, 2)
        c.put(T+0x28, initial)
        c.put(T+0x30, serial)
        c.put(STACK+0x70, count, 2)
        c.run(0x25319, (0x25353, 0x2535a))
        new = (initial+count) & MASK
        cursor = new if 0x5800 <= new <= 0x6000 else 0x5800
        require(c.get(T+0x28) == (cursor if present else initial)
                and c.get(T+0x30) == ((serial+present) & MASK), 'output cursor')
        counts['cursor'] += 1
    return dict(counts)


def browser(rows):
    totals = Counter()
    for family, i, action, value in product(range(0x5000, 0x5700, 256), range(32),
                                            range(3), (0, 1, 2, 255)):
        c = Cells(rows)
        key = family+i
        c.reg.update(rsi=key, r12=key, rdx=key, rbx=action, rdi=VALUE)
        cell = V+0x52+i if family == 0x5600 else P+0x84+i
        c.put(cell, 7, 1)
        c.put(VALUE, value, 1)
        c.put(P+0x84+63, 1, 1)
        c.put(P+0x104+i, 11, 1)
        end = c.run(0x1aff6, (0x19c8e, 0x1b0d8, 0x1b157))
        helper = family in (0x5000, 0x5100, 0x5500)
        changed = action < 2 and (action == 0 or family != 0x5500)
        stored = int(bool(value)) if helper else value
        require(c.get(cell, 1) == (stored if changed else 7)
                and c.get(VALUE, 1) == (7 if action == 2 else value), 'disk transfer')
        require(end == (0x1b0d8 if family in (0x5200, 0x5300)
                        else 0x1b157 if family == 0x5400 and changed else 0x19c8e), 'disk follow-up')
        if helper and changed:
            require(c.get(P+3, 1) == 1+stored and c.get(P+0x104+i, 1) == 11
                    and c.get(P+0x104+63, 1) == int(value == 1), 'normalized disk count')
        totals['disk_actions'] += 1

    minimum = {1:2, 2:2, 3:3, 4:4, 8:1, 11:4, 13:1}
    allowed = {1:range(2,9), 2:[2], 3:range(3,9), 4:[4,6,8], 8:range(1,9), 11:range(4,9), 13:[1]}
    for level, count in product(range(256), range(23)):
        c = Cells(rows)
        c.put(V+1, level, 1)
        c.data[P+0x44:P+0x44+count] = b'\x01'*count
        c.put(P+0x44+22, 1, 1)
        c.run(0x13e0c)
        require(c.get(G+76, 1) == int(count >= minimum.get(level, 65)), 'available minimum')
        totals['available'] += 1
    # Independently exercise the complete 64-byte count, then all level
    # bytes at the count decision without repeating the two scans each time.
    for level, count in product(range(256), range(65)):
        c = Cells(rows)
        c.put(V+1, level, 1)
        c.reg.update(rbx=P, r8=count)
        c.run(0x13647, (0x1366f,))
        require(c.get(G+74, 1) == int(count not in allowed.get(level, [])), 'Apply count')
        totals['count_gate'] += 1
    for count, late in product(range(65), (0, 1, 2)):
        c = Cells(rows)
        c.put(V+1, 1, 1)
        c.data[P+0x84:P+0x84+count] = b'\x01'*count
        if count < 64:
            c.put(P+0x84+count, 2, 1)
        for i in range(count):
            c.put(T+0x68*i+16, 1 if i >= late else 0)
        c.run(0x13618)
        require(c.get(G+74, 1) == int(count not in range(2,9)) and c.get(G+75, 1) == 1,
                'scan and leading zero')
        totals['scan'] += 1
    for last in (0, 1, 2, MASK):
        c = Cells(rows)
        c.put(P+0x84, 1, 1)
        c.put(P+0x84+21, 1, 1)
        c.put(T+16, 1)
        c.put(T+21*0x68+16, last)
        c.run(0x13618)
        require(c.get(G+75, 1) == int(last == 1), 'size equality')
        totals['equality'] += 1
    return dict(totals)


def providers(rows):
    # Both observed mode inputs, synthetic call results. The context and the
    # selected table record are separate cells. No provider implementation.
    counts = Counter()
    for mode, kind, answers, (pair, units, key, condition, present, early) in product(
            (1, 2), (0, 9, 0x16, 0xffff), ((0, 7), (7, 0), (7, 8), (65536, 1)),
            ((0, 1, 1, 0, 1, 1), (1, 0, 1, 0, 1, 1), (1, 1, 0, 0, 1, 0xaa),
             (1, 1, 23, 0, 1, 0xaa), (1, 1, 1, 2, 1, 10), (1, 1, 1, 0, 0, 0xbb),
             (1, 1, 1, 0, 1, None), (1, 16, 22, 1, 1, None))):
        c = Cells(rows)
        c.reg.update(rdi=mode, r12=pair, rsi=pair, r15=units, r14=key, r13=2)
        c.provider_results = list(answers)
        entry = T+max(0, key-1)*0x68
        c.put(entry+0x38, condition, 1)
        c.put(entry+0x50, 0x16000 if present else 0)
        c.put(0x16088, 0x16200)
        c.put(0x16206, kind, 2)
        c.run(0x1c45f, (0x1c96e,))
        site = {9:0x1c6df, 0x16:0x1c69c}.get(kind)
        attempts = (1+int(bool(answers[0] & 65535))) if site and early is None else 0
        status = (answers[attempts-1] & 65535) if attempts else (early or 0)
        require(c.reg['rax'] == status and [p for p in c.calls if p in (0x1c69c, 0x1c6df)]
                == [site]*attempts, 'provider result')
        counts['cases'] += 1
        counts['calls'] += attempts
        counts['zero_without_call'] += int(not status and not attempts)
    return dict(counts)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('--llvm-library', type=Path, required=True)
    args = parser.parse_args()
    module, pe, qs, conds = inputs(args.work)
    code, audit = decode(args.work, args.llvm_library, module, pe)
    rows = prepare(code)
    result = {'status': 'OFFLINE_TESTED', 'interpretation': 'NEEDS_REVIEW',
              'scope': 'Fixed PSCN24WW slices with synthetic data and call boundaries. No live I/O.',
              'module': MODULE, 'sha256': DIGEST, 'native': audit, 'catalog': catalog(pe, qs, conds),
              'flow': anchors(code, pe), 'selection': selection(rows), 'browser': browser(rows),
              'providers': providers(rows), 'sizes': sizes(rows),
              'compatibility': compatibility(rows), 'output': output(rows)}
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
