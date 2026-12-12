#!/usr/bin/env python3
"""Reject incorrect links, field encodings and range endpoints in scratch copies."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import verify_stage57_raid_decisions as audit
import stage57_raid_projection as projection
from test_stage57_raid_routing import reject


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('work', type=Path)
    parser.add_argument('--llvm-library', type=Path, required=True)
    args = parser.parse_args()
    module, pe, qs, _ = audit.inputs(args.work)
    code, _ = audit.native(args.work, args.llvm_library, module, pe)
    audit.anchors(code, pe, qs)

    def edit(pc, op):
        return {**code, pc: (code[pc][0], op)}

    edits = [(0x131d1, 'call 0x1e620'), (0x17f81, 'call 0x13044'),
             (0x1ee37, 'je 0x1ee45'), (0x1ed0a, 'or WORD PTR [rbx+0x26],0x4'),
             (0x20124, 'mov r8d,0x228'), (0x24a98, 'call 0x24e1c'),
             (0x24f51, 'call 0x36458'), (0x24fdc, 'cmove edi,r14d')]
    for pc, op in edits:
        reject(lambda: audit.anchors(edit(pc, op), pe, qs), 'changed operation')
    reject(lambda: audit.anchors(edit(0x1effc, 'jmp 0x208fb'), pe, qs), 'epilogue edges')
    reject(lambda: audit.anchors(edit(0x1e68d, 'jmp 0x1eddb'), pe, qs), 'epilogue edges')
    changed = bytearray(pe)
    changed[0x130ca+3] ^= 1
    reject(lambda: audit.anchors(code, changed, qs), 'working roots')
    wrong = {**qs, 0x79: {**qs[0x79], 'byte_offset': 68}}
    reject(lambda: audit.anchors(code, pe, wrong), 'field binding')
    wrong = {**qs, 0x3416: {**qs[0x3416], 'options': qs[0x3416]['options'][:-1]}}
    reject(lambda: audit.anchors(code, pe, wrong), 'IFR levels')

    def display(rows):
        projection.display(rows, pe)

    changes = [(0xa4b9, 'mov DWORD PTR [rdx],0x0', display, 'display level'),
               (0x16e05, 'jne 0x16e31', display, 'tag display branch'),
               (0x235f8, 'je 0x2361a', projection.restore, 'import tag'),
               (0x235fa, 'mov eax,0x2', projection.restore, 'import tag'),
               (0x2376f, 'je 0x2377b', projection.restore, 'import flags'),
               (0x2377b, 'bt eax,0x1f', projection.restore, 'import flags'),
               (0x23781, 'or WORD PTR [rdi+0x26],0x8', projection.restore, 'import flags'),
               (0x13132, 'cmp rax,0x8', projection.shape, 'level gate'),
               (0x13185, 'cmp rax,0x4', projection.shape, 'level gate'),
               (0x13509, 'cmp ecx,0x3', projection.classes, 'class gate'),
               (0x135c8, 'setne r9b', projection.classes, 'class gate'),
               (0x9ac2, 'jbe 0x9a8d', projection.count_gate, 'loop bound'),
               (0x17f98, 'jbe 0x17fa0', projection.count_gate, 'count veto'),
               (0x9aac, 'mov ecx,0x17f', projection.word_cases, 'counted types'),
               (0x26792, 'jb 0x267ac', projection.word_cases, 'tag units'),
               (0x24135, 'bts DWORD PTR [rdi+0x80],0x1e', projection.word_cases, 'record fields'),
               (0x24144, 'jne 0x2414e', projection.word_cases, 'record fields'),
               (0x1e749, 'jae 0x1ed98', projection.boundaries, 'index gate'),
               (0x1e9ca, 'and rax,0xfffffffffffff000', projection.boundaries, 'alternate size'),
               (0x131dc, 'cmp eax,r10d', projection.boundaries, 'probe status'),
               (0x13202, 'jbe 0x1349e', projection.boundaries, 'probe status')]
    for pc, op, fn, reason in changes:
        reject(lambda: fn(projection.prepare(edit(pc, op))), reason)
    print(f'PASS: {len(changes)+len(edits)+5} rejected RAID decision mutations')


if __name__ == '__main__':
    main()
