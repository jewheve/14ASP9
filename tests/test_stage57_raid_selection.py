#!/usr/bin/env python3
"""Require the RAID review to notice isolated table, operand and control-flow changes."""
import argparse
from copy import deepcopy
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import verify_stage57_raid_selection as audit
from test_stage57_raid_routing import reject


def check_mb_rounding(rows):
    """Three separate starts for the worked 100 MiB comparison in the report."""
    for start, expected_bytes, expected_mb in (
            (0x173ec, 104857600, 105), (0x17cac, 104857600, 104), (0x131c7, 105000000, 105)):
        cells = audit.Cells(rows)
        cells.capacity = 204800
        cells.put(audit.V+4, 2, 1)
        cells.put(audit.V+1, 8, 1)
        cells.put(audit.P+0x84, 1, 1)
        cells.put(audit.T, 1, 2)
        cells.put(audit.D+0x1c, 1, 2)
        cells.reg.update(r8=audit.D, rdi=1)
        cells.run(start, (0x1347e, 0x1349e) if start == 0x131c7 else ())
        audit.require((cells.get(audit.D), cells.get(audit.V+0x152), cells.get(audit.V+0x15a))
                      == (204800, expected_bytes, expected_mb), 'MB rounding and clamp')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('work', type=Path)
    parser.add_argument('--llvm-library', type=Path, required=True)
    args = parser.parse_args()
    module, pe, qs, conds = audit.inputs(args.work)
    code, _ = audit.decode(args.work, args.llvm_library, module, pe)
    audit.catalog(pe, qs, conds)
    audit.anchors(code, pe)
    check_mb_rounding(audit.prepare(code))
    count = 0

    def bad(fn, reason):
        nonlocal count
        reject(fn, reason)
        count += 1

    def edit(pc, op):
        return {**code, pc: (code[pc][0], op)}

    for n, key, value, why in (
            (0x3414, 'byte_offset', 338, 'binding'), (0x3417, 'range', [1, 4, 0], 'size and unit'),
            (0x3414, 'conditions', [], 'IFR predicates'), (0x341a, 'question_flags', 0, 'callback flag'),
            (0x5315, 'byte_offset', 154, 'selection aliases'), (0x561f, 'byte_offset', 163, 'virtual selection')):
        wrong = {**qs, n: {**qs[n], key: value}}
        bad(lambda: audit.catalog(pe, wrong, conds), why)
    wrong = deepcopy(conds)
    wrong[qs[0x3417]['options'][0]['conditions'][-1]]['expression'][0][2][1] = 1
    bad(lambda: audit.catalog(pe, qs, wrong), 'IFR predicates')
    for pc, why in ((0x1b3e4+20, 'selection dispatch'), (qs[0x3414]['offset']-0xe06440+15, 'encoded limits')):
        data = bytearray(pe)
        data[pc] ^= 1
        bad(lambda: audit.catalog(data, qs, conds), why)
    data = bytearray(pe)
    data[0x17461+3] ^= 1
    bad(lambda: audit.anchors(code, data), 'root binding')
    for pc, op in ((0x67a, 'mov DWORD PTR [rax+0x338],0x40'), (0x89c, 'mov DWORD PTR [rax+0x350],0x20'),
                   (0x19f0, 'mov r14d,0x8a00'), (0x17647, 'call 0x13044'), (0x2415, 'mov QWORD PTR [r14+0x188],rax'),
                   (0x252c7, 'call 0x99a8'), (0x24ffa, 'jbe 0x24edd'), (0x1c69c, 'call 0x2b540')):
        bad(lambda: audit.anchors(edit(pc, op), pe), 'changed operation')

    changes = [
        (0x12504, 'mov BYTE PTR [rdx+rbx*1+0x184],0x5', audit.selection, 'class to P'),
        (0x17468, 'cmp BYTE PTR [rax+rdi*1+0x84],0x2', audit.selection, 'selection order'),
        (0x17573, 'shr rbx,0x2', audit.selection, 'selection shape'),
        (0x17486, 'cmp cl,0x4', audit.selection, 'selection flags'),
        (0x176af, 'jbe 0x176b7', audit.selection, 'Apply size result'),
        (0x1a130, 'mov BYTE PTR [rax+0x4],0x3', audit.sizes, 'unit callback'),
        (0x17e36, 'imul rbx,rbx,0x400', audit.sizes, 'numeric conversion'),
        (0x17355, 'shr rbx,0x11', audit.sizes, 'display division'),
        (0x17d27, 'cmp ax,0x2', audit.sizes, 'numeric conversion'),
        (0x132be, 'mov ebx,0x68', audit.sizes, 'clamp units'),
        (0x1b1a8, 'je 0x1b1bd', audit.browser, 'disk transfer'),
        (0x1b0c2, 'mov BYTE PTR [rsi+rcx*1-0x517b],al', audit.browser, 'disk transfer'),
        (0x1552b, 'dec BYTE PTR [rcx+0x3]', audit.browser, 'normalized disk count'),
        (0xae53, 'jb 0xae5a', audit.compatibility, 'compatibility result'),
        (0xaee8, 'jne 0xb01b', audit.compatibility, 'compatibility result'),
        (0xaf61, 'jne 0xb01b', audit.compatibility, 'compatibility result'),
        (0xab0f, 'mov BYTE PTR [rsp+rdx*1+0x20],0x0', audit.compatibility, 'compatibility result'),
        (0x1c649, 'cmp WORD PTR [rcx+0x6],0x8', audit.providers, 'provider result'),
        (0x1c6f4, 'je 0x1c63b', audit.providers, 'provider result'),
        (0x21177, 'jb 0x21188', audit.output, 'input gate'),
        (0x24ef4, 'sub dx,0x5', audit.output, 'state filter'),
        (0x252d6, 'cmove edi,r14d', audit.output, 'output result'),
        (0x25337, 'cmovae rcx,rdi', audit.output, 'output cursor'),
    ]
    for pc, op, test, why in changes:
        bad(lambda: test(audit.prepare(edit(pc, op))), why)
    print(f'PASS: {count} selection, size, conflict and output mutations rejected')


if __name__ == '__main__':
    main()
