#!/usr/bin/env python3
"""Corrupt one in-memory fact at a time, retaining all original files."""
import argparse
from copy import deepcopy
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import verify_stage57_raid_routing as audit


def reject(fn, reason):
    try:
        fn()
    except ValueError as exc:
        if reason in str(exc):
            return
        raise
    raise ValueError('accepted ' + reason)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('work', type=Path)
    parser.add_argument('--llvm-library', type=Path, required=True)
    args = parser.parse_args()
    module, pe, qs, conds = audit.inputs(args.work)
    code, _ = audit.native(args.work, args.llvm_library, module, pe)
    audit.catalog(pe, qs, conds)
    audit.names(code, pe)
    audit.policies(code, pe)
    mutations = [
        (audit.names, 0x196e0, 'mov ebx,0xc', 'name dispatch'),
        (audit.names, 0x1977e, 'mov r9d,0xe7', 'name dispatch'),
        (audit.names, 0x197c7, 'call QWORD PTR [r10+0x20]', 'changed operation'),
        (audit.names, 0x197de, 'test eax,eax', 'changed operation'),
        (audit.names, 0x199ee, 'movabs rax,0x8000000000000002', 'EFI errors'),
        (audit.policies, 0x1af7f, 'je 0x19c8e', 'changed operation'),
        (audit.policies, 0x1a035, 'mov BYTE PTR [rcx+0xf],al', 'policy transfer'),
        (audit.policies, 0x1a184, 'mov al,BYTE PTR [rcx+0x11]', 'policy transfer'),
        (audit.policies, 0x17f54, 'or WORD PTR [rcx+0x26],0x4', 'cache flags'),
        (audit.policies, 0x17f59, 'cmp BYTE PTR [rdx+0x11],0x3', 'cache flags'),
        (audit.policies, 0x1ee20, 'mov r8d,0x1bfb', 'changed operation'),
    ]
    for fn, pc, replacement, reason in mutations:
        changed = {**code, pc: (code[pc][0], replacement)}
        reject(lambda: fn(changed, pe), reason)
    fields = [(9, 'question_flags', 4, 'reference identity'),
              (0x340f, 'varstore_info', 14, 'binding'),
              (0x3411, 'conditions', [], 'IFR decision'),
              (0x341e, 'options', qs[0x341d]['options'], 'policy options')]
    for qid, key, value, reason in fields:
        q = deepcopy(qs[qid])
        q[key] = value
        reject(lambda: audit.catalog(pe, {**qs, qid: q}, conds), reason)
    wrong = bytearray(pe)
    wrong[0x1b3e4 + 0x15] = wrong[0x1b3e4 + 0x16]
    reject(lambda: audit.catalog(wrong, qs, conds), 'dispatch')
    print(f'PASS: {len(mutations)+len(fields)+1} rejected routing and field mutations')


if __name__ == '__main__':
    main()
