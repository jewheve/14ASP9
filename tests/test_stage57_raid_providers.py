#!/usr/bin/env python3
"""Vary a single item of evidence at a time, including successful but wrong transfers."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import verify_stage57_raid_providers as audit
from stage57_raid_transfers import AHCI, NVME, Trace, oracle, positions, readback
from test_stage57_raid_routing import reject
from verify_setup_map import require


def validate(code):
    rows = audit.compile_rows(code)
    for kind, group in ((NVME, 8), (AHCI, 2)):
        for mode in (1, 2):
            trace = oracle(kind, 4096, group, mode, 0x5801, 18)
            for failures, target, result in (({}, trace, 0), ({0: 3}, trace[:1]+trace, 0),
                                             ({0: 3, 1: 4}, trace[:1]*2, 4)):
                t = Trace(rows, kind, 4096, group, failures)
                status = t.project(mode, 0x5801, 18, dispatch=True)
                require((status, t.events) == (result, target), 'incorrect transfer')
    require(positions(rows, 0x5ffe, 2) == (0x6000, 2, 0x6000, 1024), 'output')
    window = bytearray(8192)
    window[520:528] = bytes.fromhex('0059000000fc0100')
    require(readback(rows, window) == (0x5900, 126), 'input')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('work', type=Path)
    parser.add_argument('--llvm-library', type=Path, required=True)
    args = parser.parse_args()
    module, pe, _, _ = audit.inputs(args.work)
    code, _ = audit.decode(args.work, args.llvm_library, module, pe)
    audit.anchors(code, pe)
    validate(code)
    count = 0
    for pc in (0x2118, 0x2358, 0x2407, 0x2415, 0x916c, 0xda8c, 0xf314, 0xf44d,
               0x10e0b, 0x112b6, 0x1cceb, 0x20f0b, 0x20f7f, 0x24b3f, 0x2524d,
               0x2b4e2, 0x2ba20, 0x2ca73):
        changed = {**code, pc: (code[pc][0], 'nop')}
        reject(lambda: audit.anchors(changed, pe), 'changed operation')
        count += 1
    for at, reason in ((0x1c63e, 'root binding'), (0x389fe, 'context table'), (0x38a22, 'context table'),
                       (0x3ded8, 'label'), (0x3bf08, 'label'), (0x40e68, 'label')):
        data = bytearray(pe)
        data[at] ^= 1
        reject(lambda: audit.anchors(code, data), reason)
        count += 1
    for pc, op, reason in (
            (0x1c370, 'mov eax,0x1', 'incorrect transfer'),
            (0x1c6f4, 'jne 0x1c944', 'incorrect transfer'),
            (0x117a6, 'shl r8d,0x8', 'incorrect transfer'),
            (0x11832, 'add rbp,0x1', 'incorrect transfer'),
            (0x11895, 'mov r9,r15', 'incorrect transfer'),
            (0x11990, 'mov rcx,QWORD PTR [rax+0xb0]', 'incorrect transfer'),
            (0x2b6ad, 'shl ecx,0x8', 'incorrect transfer'),
            (0x2b73f, 'add rsi,0x1', 'incorrect transfer'),
            (0x2b788, 'mov r9,r14', 'incorrect transfer'),
            (0x2b87f, 'shl r8,0x8', 'incorrect transfer'),
            (0x24f93, 'cmovae r9,rax', 'output'),
            (0x2506d, 'shl edx,0x8', 'output'),
            (0x251c0, 'mov DWORD PTR [rax+0x4],edx', 'output'),
            (0x20f89, 'movzx edi,WORD PTR [rax+0x20e]', 'input'),
            (0x20f90, 'mov ebx,DWORD PTR [rax+0x204]', 'input'),
            (0x20f96, 'shr di,0x8', 'input')):
        changed = {**code, pc: (code[pc][0], op)}
        reject(lambda: validate(changed), reason)
        count += 1
    print(f'PASS: {count} controller, position, copy and retry mutations rejected')


if __name__ == '__main__':
    main()
