#!/usr/bin/env python3
"""Check rejection of incorrect joins and predictions. Only local fixtures change."""
import argparse
import copy
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import verify_stage57_raid as raid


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
    args = parser.parse_args()
    path = args.work / 'inventory/local-only/pe' / (raid.DIGEST + '.efi')
    pe = path.read_bytes()
    raid.require(raid.sha(pe) == raid.DIGEST, 'input digest')
    tables = {name: raid.unique(raid.read(raid.DB / (name + '.json')), 'id')
              for name in ('modules', 'packages', 'formsets', 'varstores', 'questions', 'conditions')}
    qs, cs, _ = raid.audit_catalog(tables, pe)
    raid.check_selectors(qs, cs, pe)
    base = tables['modules'][raid.MODULE]['offset']
    raid.check_explorer(tables, pe, base)
    forms = tables['packages']['HF:decoded-main:e5ffc4']
    forms['formsets'] = [raid.FS]
    reject(lambda: raid.check_explorer(tables, pe, base), 'File Explorer identity')
    forms['formsets'] = [raid.EXPLORER]
    forms['rva'] += 4
    reject(lambda: raid.check_explorer(tables, pe, base), 'early package mismatch')
    forms['rva'] -= 4
    raid.audit_queue(qs)
    question = qs[0x3827]
    opt = question['options'][0]
    original = opt['conditions']
    opt['conditions'] = original[:-1]
    reject(lambda: raid.audit_catalog(tables, pe), 'option mismatch')
    opt['conditions'] = original
    cond = cs[original[-2]]
    saved = cond['question_inputs']
    cond['question_inputs'] = {}
    reject(lambda: raid.audit_catalog(tables, pe), 'IFR reference mismatch')
    cond['question_inputs'] = saved

    def bad(qid, key, replacement, expected):
        changed = copy.deepcopy(qs[qid])
        changed[key] = replacement
        reject(lambda: raid.check_selectors({**qs, qid: changed}, cs, pe), expected)

    bad(0x3827, 'varstore', raid.VIRT, 'selector field')  # same byte offset, different declaration
    bad(0x3441, 'conditions', [], 'question scope')
    bad(0x3416, 'options', qs[0x3416]['options'][1:], 'level options')
    bad(0x3011, 'options', qs[0x3011]['options'][::-1], 'option value')
    ref = cs[qs[0x3011]['options'][16]['conditions'][0]]['expression'][0][2][0]
    bad(ref, 'conditions', [], 'slot input')
    changed = copy.deepcopy(cs)
    changed[original[-2]]['expression'][0][2][1] = 0
    reject(lambda: raid.check_selectors(qs, changed, pe), 'wrong suppression predicate')
    code = raid.instructions(path, pe)
    raid.cases(code)
    # Wrong scalar hypotheses must disagree with the independent table.
    for pc, replacement, reason in ((0x17a3c, '0', 'level'), (0x1a5d0, '0', 'disk filter'),
                                    (0x1228a, '1', 'controller slot')):
        altered = copy.deepcopy(code)
        altered[pc][2][-1] = '0x' + replacement
        reject(lambda: raid.cases(altered), reason)
    unknown = {raid.LEVEL[0]: (raid.LEVEL[1], 'unknown', ['x'])}
    reject(lambda: raid.project(unknown, raid.LEVEL, 0), 'unsupported projection')
    print('PASS: 14 rejected mutations across catalog, selectors and native projections')


if __name__ == '__main__':
    main()
