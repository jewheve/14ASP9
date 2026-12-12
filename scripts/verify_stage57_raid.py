#!/usr/bin/env python3
"""Audit the second RAIDXpert2 presentation path in PSCN24WW, offline only.

Match the IFR catalog to the exact module, check table dispatch and native
windows, then compare bounded instruction projections with decision tables.
No firmware is executed. Only counts, hashes and research coordinates leave here.
"""
import argparse
from collections import Counter
import gzip
import json
from pathlib import Path
import re
from struct import unpack_from
import subprocess

from setup_ifr_map import (CONDITIONS, QUESTIONS, expression, read, sha, u16, walk_ifr)
from verify_setup_map import decode_windows, require

ROOT = Path(__file__).resolve().parents[1]
DB = ROOT / 'evidence/setup'
MODULE = 'PE:decoded-main:e06440'
DIGEST = '7ecd71840f788b81d5b130243071da653b667fda66e2e01fef46639e52b6bde0'
FS = 'FS:decoded-main:e583c8'
EXPLORER = 'FS:decoded-main:e5ffc8'
EXPLORER_GUID = 'fe561596-e6bf-41a6-8376-c72b719874d0'
GUID = 'aa5d54a2-59c8-458b-80d8-e41944ad1d99'
DISABLE = 'C:decoded-main:e5f3e1'
GUI, PHYS, VIRT = ('VS:decoded-main:' + suffix for suffix in ('e583fb', 'e5841f', 'e58443'))
# Question ID -> declaration, selection offset, per-slot flag base, token table,
# outer equality input (independent of the individual options).
SELECTORS = {
    0x3011: (GUI, 0x64, 0x66, 0x3dac0, None),
    0x3422: (VIRT, 9, 0x12, 0x3db70, 0x3441),
    0x3441: (VIRT, 9, 0x12, 0x3db70, 0x3442),
    0x3442: (VIRT, 9, 0x12, 0x3db70, None),
    0x3812: (PHYS, 1, 0x44, 0x3dbf0, 0x9c),
    0x3827: (PHYS, 1, 0x44, 0x3dbf0, 0x9d),
}
# level -> GUI input offset, descriptor word, virtual buffer word, byte at +3
LEVELS = {
    8: (0x56, 0x1bf7, 0x0801, 2), 13: (0x58, 0x1bfb, 0x0101, 2),
    1: (0x52, 0x1bf6, 0x0802, 2), 2: (0x53, 0x1bf6, 0x0202, 2),
    3: (0x54, 0x1bf5, 0x0803, 2), 11: (0x57, 0x1bfa, 0x0804, 2),
    4: (0x55, 0x1bf6, 0x0804, 2), 15: (None, 0x1bfd, 0x0101, 3),
}
# Selected, disjoint half-open executable RVAs. Never include jump tables as code.
WINDOWS = [
    (0x3c7, 0x401), (0x45e, 0x50d), (0x510, 0x6e4), (0x835, 0x895),
    (0x1cce, 0x1d0b), (0x1ddf, 0x1de4), (0x2464, 0x2471), (0x262c, 0x2659),
    (0x387a, 0x38dd),
    (0x11e20, 0x11f1c), (0x12184, 0x12208), (0x12208, 0x123aa),
    (0x123ac, 0x125d8), (0x12aea, 0x12ba5), (0x12bec, 0x12d3a),
    (0x12f64, 0x12ffb), (0x1437c, 0x143d1), (0x14916, 0x1492f), (0x15618, 0x1565c),
    (0x1791c, 0x17ab5), (0x19a40, 0x19d0b), (0x19f3d, 0x19fd3),
    (0x1a1fa, 0x1a527), (0x1a53d, 0x1a6d6), (0x1b07d, 0x1b084),
    (0x1b34a, 0x1b394), (0x1b410, 0x1b749), (0x33df0, 0x33f09),
    (0x33f0c, 0x3400a), (0x3400c, 0x3410c), (0x36458, 0x364d8),
    (0x367e8, 0x368c3),
]
CALLS = {
    0x4cf: 0x33df0, 0x1a51d: 0x167b4, 0x2654: 0x1b410, 0x1b653: 0x33df0, 0x19c8e: 0x11e20,
    0x11e43: 0x3400c, 0x11e9c: 0x3400c, 0x11ee7: 0x3400c, 0x340d4: 0x33f0c,
    0x19cde: 0x121cc, 0x19ce3: 0x12208, 0x19d04: 0x1437c,
    0x1234b: 0x33b78, 0x12b0b: 0x33b78, 0x12f86: 0x33b78,
    0x19fb5: 0x1791c, 0x1a351: 0x168e0, 0x1a59a: 0x15618,
    0x15621: 0x121cc, 0x15626: 0x123ac, 0x1564e: 0x12bec,
    0x1a63a: 0x18d5c, 0x121e1: 0x36458, 0x364c8: 0x367e8,
}
# RIP-relative operands end in a signed disp32 at these sites.
REFS = {
    0x464: 0x59b08, 0x472: 0x51c70, 0x48c: 0x59b00, 0x4ad: 0x59b00,
    0x4b4: 0x59c80, 0x4c1: 0x59b80, 0x4c8: 0x59ad8, 0x4d4: 0x59af8,
    0x1a50d: 0x5a4e0, 0x3ce: 0x5a578, 0x3d7: 0x51c30, 0x3eb: 0x5a570, 0x3f4: 0x51c00,
    0x1b4b7: 0x5a500, 0x1b4f5: 0x5a510, 0x1b541: 0x5a4e0,
    0x1b548: 0x194f0, 0x1b552: 0x197e8, 0x1b55d: 0x19a40,
    0x1b526: 0x51c70, 0x1b532: 0x51f50, 0x1b57a: 0x43920,
    0x1b636: 0x51f68, 0x1b645: 0x51f80, 0x1b64c: 0x43970, 0x33ebc: 0x5a578,
    0x11e2f: 0x5a500, 0x11e36: 0x3bfb8, 0x11e88: 0x5a510, 0x11e8f: 0x3bfd8,
    0x11ed3: 0x5a4e0, 0x11eda: 0x3bff8, 0x34093: 0x5a570,
    0x33f3f: 0x51ca0, 0x33f6b: 0x51f68, 0x1227a: 0x5a500,
    0x12338: 0x3dac0, 0x12470: 0x5a510, 0x12af1: 0x3dbf0, 0x12cf3: 0x5a4e0,
    0x12f6b: 0x3db70, 0x19cb7: 0x5a500, 0x19fa9: 0x5a4e0, 0x17989: 0x5a4e0,
    0x1a31c: 0x5a4e0, 0x1a59f: 0x5a510, 0x1a659: 0x5a510,
}


def unique(rows, key):
    result = {item[key]: item for item in rows}
    require(len(rows) == len(result), 'duplicate ' + key)
    return result


def check_explorer(tables, pe, base):
    forms = tables['packages']['HF:decoded-main:e5ffc4']
    strings = [tables['packages']['HS:decoded-main:' + key] for key in ('e600c4', 'e604ce')]
    require(forms['formsets'] == [EXPLORER] and tables['formsets'][EXPLORER]['guid'] == EXPLORER_GUID
            and forms['code_linked_english'] == strings[0]['id'], 'File Explorer identity')
    for addr, packages in ((0x59b80, [forms]), (0x59c80, strings)):
        cursor = addr+4
        for pkg in packages:
            end = cursor + pkg['length']
            require(pkg['module'] == MODULE and pkg['pe_offset'] == pkg['rva'] == cursor
                    and pkg['offset'] == base+cursor and sha(pe[cursor:end]) == pkg['sha256'],
                    'early package mismatch')
            cursor = end
        require(unpack_from('<I', pe, addr)[0] == cursor-addr, 'early package prefix')
    rows, _ = walk_ifr(pe, forms['rva']+4, forms['rva']+forms['length'])
    ids = [u16(raw, 6) for _, op, _, raw, _ in rows if op in QUESTIONS]
    require(len(ids) == 6 and 0x3416 not in ids, 'File Explorer questions')
    return {'formset': EXPLORER, 'package_sha256': forms['sha256'], 'question_ids': ids}


def audit_catalog(tables, pe):
    """Compare raw scope stacks, operands, option ownership and field coordinates."""
    module = tables['modules'][MODULE]
    pkg = tables['packages']['HF:decoded-main:e583c4']
    strings = tables['packages']['HS:decoded-main:e49db4']
    base = module['offset']
    for package, at in ((pkg, 0x51f84), (strings, 0x43974)):
        size = package['length']
        require(package['module'] == MODULE and package['offset'] == base + at
                and package['pe_offset'] == package['rva'] == at
                and unpack_from('<I', pe, at - 4)[0] == size + 4
                and sha(pe[at:at+size]) == package['sha256'], 'wrong package or prefix')
    require(pkg['code_linked_english'] == strings['id'] and pkg['formsets'] == [FS]
            and tables['formsets'][FS]['guid'] == GUID, 'FormSet identity')
    rows, ends = walk_ifr(pe, pkg['rva'] + 4, pkg['rva'] + pkg['length'])
    require(len(rows) == pkg['opcode_count'] == 6387, 'opcode inventory')
    def by_id(tag, i):
        return f'{tag}:decoded-main:{base + rows[i][0]:x}'

    questions, conditions, options = {}, {}, Counter()
    for i, (pos, op, scoped, raw, outer) in enumerate(rows):
        if op not in QUESTIONS and op not in CONDITIONS and op != 9:
            continue
        scopes = [by_id('C', k) for k in outer if rows[k][1] in CONDITIONS]
        enclosing = next((by_id('Q', k) for k in reversed(outer) if rows[k][1] in QUESTIONS), None)
        form = next((by_id('F', k) for k in reversed(outer) if rows[k][1] == 1), None)
        if op == 9:
            parent = questions[enclosing]
            option = parent['options'][options[enclosing]]
            options[enclosing] += 1
            require(len(raw) == 7 and raw[5] == 0 and option['value_type'] == 'uint8'
                    and (option['offset'], option['length'], option['label_id'], option['flags'],
                         option['value'], option['conditions']) ==
                    (base+pos, 7, u16(raw, 2), raw[4], raw[6], scopes), 'option mismatch')
            continue
        if op in QUESTIONS:
            key = by_id('Q', i)
            item = questions[key] = tables['questions'][key]
            require(item['kind'] == QUESTIONS[op] and item['question_flags'] == raw[12]
                    and (item['question_id'], item['varstore_id'], item['varstore_info']) ==
                    unpack_from('<HHH', raw, 6), 'question header')
            if item.get('varstore'):
                store = tables['varstores'][item['varstore']]
                require(store['formset'] == FS and store['varstore_id'] == item['varstore_id']
                        and item['byte_offset'] == item['varstore_info'], 'declaration identity')
            if op in (5, 6, 7):
                require(item['width_bytes'] == (1 if op == 6 else 1 << (raw[13] & 3)),
                        'question width')
        else:
            key = by_id('C', i)
            item = conditions[key] = tables['conditions'][key]
            expr = expression(rows, ends, i)
            for token in expr:
                token[0] += base
            require(item['kind'] == CONDITIONS[op] and item['expression'] == expr
                    and item['question'] == enclosing and item['body_end'] == base + rows[ends[i]][0] + 2,
                    'condition mismatch')
        require(item['offset'] == pos+base and item['length'] == len(raw) and item['formset'] == FS
                and item['form'] == form and item['package'] == pkg['id']
                and item['conditions'] == scopes, 'owner or enclosing scope')
    for name, checked in [('questions', questions), ('conditions', conditions)]:
        require(set(checked) == {k for k, v in tables[name].items() if v['formset'] == FS},
                'incomplete ' + name)
    require(all(options[k] == len(q.get('options', [])) for k, q in questions.items()), 'option count')
    by_qid = unique(list(questions.values()), 'question_id')
    for item in conditions.values():
        refs = {}
        for _, op, args, *_ in item['expression']:
            require(op in ('EqIdVal', 'EqIdId', 'And', 'Not', 'End', 'True'), 'unexpected operation')
            if op in ('EqIdVal', 'EqIdId'):
                for ref in args[:2 if op == 'EqIdId' else 1]:
                    refs[str(ref)] = [by_qid[ref]['id']]
        require(refs == item['question_inputs'] and not item['rule_inputs'], 'IFR reference mismatch')
    return by_qid, conditions, {'opcodes': len(rows), 'questions': len(questions),
                                'conditions': dict(Counter(c['kind'] for c in conditions.values())),
                                'one_of_questions': len(options), 'options': sum(options.values())}


def check_selectors(qs, conds, pe):
    def equality(cid, ref, value):
        c = conds[cid]
        require(c['kind'] == 'SuppressIf' and [t[1:] for t in c['expression']]
                == [['EqIdVal', [ref, value]]], 'wrong suppression predicate')

    require([t[1:] for t in conds[DISABLE]['expression']] == [['True', None]]
            and conds[DISABLE]['kind'] == 'DisableIf', 'numeric input scope')
    require({qid for qid, q in qs.items() if len(q.get('options', [])) == 32} == SELECTORS.keys(),
            'selector set changed')
    require(qs[0x3010]['reference']['form_candidates'] == [qs[0x3011]['form']], 'controller form')
    require([(qs[n]['varstore'], qs[n]['byte_offset']) for n in (0x9c, 0x9d)]
            == [(PHYS, 0), (PHYS, 0x2c9)], 'disk question inputs')
    inputs, links = set(), 0
    result = []
    for qid, (store, offset, start, table, outer) in SELECTORS.items():
        q = qs[qid]
        require((q['kind'], q['varstore'], q['byte_offset'], q['width_bytes'], q['question_flags'])
                == ('OneOf', store, offset, 1, 4), 'selector field')
        require(len(q['conditions']) == int(outer is not None), 'question scope')
        if outer is not None:
            equality(q['conditions'][0], outer, 0)
        for i, opt in enumerate(q['options']):
            require(opt['value'] == i+1 and opt['flags'] == (16 if i == 0 else 0)
                    and opt['label_id'] == u16(pe, table+2*i), 'option value, flag or label')
            predicates = [(start+i, 0)]
            if qid == 0x3827:
                predicates.insert(0, (0x184+i, 4))
            local = opt['conditions'][len(q['conditions']):]
            require(len(local) == len(predicates) and opt['conditions'] == q['conditions'] + local,
                    'separate option and question scopes')
            for cid, (at, test) in zip(local, predicates):
                c = conds[cid]
                ref = c['expression'][0][2][0]
                equality(cid, ref, test)
                source = qs[ref]
                require(c['question'] == q['id'] and source['varstore'] == store
                        and source['byte_offset'] == at and source['width_bytes'] == 1
                        and (source['kind'], source['conditions']) ==
                        (('CheckBox', []) if i < 16 else ('Numeric', [DISABLE])), 'slot input')
                inputs.add(source['id'])
                links += 1
        result.append({'question': q['id'], 'qid': hex(qid), 'store': store, 'offset': offset,
                       'token_table_rva': table, 'outer_input': qs[outer]['id'] if outer else None})
    level = qs[0x3416]
    require((level['varstore'], level['byte_offset'], level['width_bytes'], level['question_flags'])
            == (VIRT, 1, 1, 4), 'level field')
    require([o['value'] for o in level['options']] == [8, 13, 1, 2, 3, 11, 4], 'level options')
    require(len(level['conditions']) == 2, 'level scope')
    hide, gray = level['conditions']
    equality(hide, 0x76, 0)
    require(conds[gray]['kind'] == 'GrayOutIf' and [t[1:] for t in conds[gray]['expression']]
            == [['EqIdVal', [0x78, 0], True], ['Not', None], ['End', None]]
            and [(qs[n]['varstore'], qs[n]['byte_offset']) for n in (0x76, 0x78)]
            == [(GUI, 0x4d), (GUI, 0x4f)], 'level outer predicate')
    refs15 = [c['id'] for c in conds.values() if any(t[1:3] == ['EqIdVal', [0x3416, 15]]
                                                    for t in c['expression'])]
    require(len(refs15) == 4 and qs[0x3423]['id'] == 'Q:decoded-main:e5b05a'
            and 0x3450 not in qs, 'level 15 references')
    for opt in level['options']:
        cid = opt['conditions'][-1]
        ref = conds[cid]['expression'][0][2][0]
        equality(cid, ref, 0)
        require(conds[cid]['question'] == level['id'] and qs[ref]['varstore'] == GUI
                and qs[ref]['byte_offset'] == LEVELS[opt['value']][0], 'level gate')
    return {'selectors': result, 'option_occurrences': sum(len(qs[n]['options']) for n in SELECTORS),
            'distinct_flag_questions': len(inputs), 'option_local_predicates': links,
            'level': level['id'], 'level_options': len(level['options']), 'level_15_conditions': refs15}


def audit_queue(qs):
    packets = [p for p in read(DB / 'review-queue/index.json')['packets'] if p['formset'] == FS]
    seen, counts = set(), {}
    for p in packets:
        path = DB / 'review-queue' / ('packet-' + p['packet_id'] + '.json.gz')
        require(str(path.relative_to(ROOT)) == p['path'] and p['source_module'] == MODULE, 'packet source')
        with gzip.open(path, 'rt', encoding='utf-8') as src:
            body = json.load(src)
        require(body['packet_id'] == p['packet_id'], 'packet identity')
        for row in body['questions']:
            q = qs[row['question_id']]
            require(q['id'] == row['id'] and q.get('varstore', 'UNBOUND') == p['varstore']
                    and row['id'] not in seen, 'packet membership or duplicate')
            seen.add(row['id'])
        counts[p['packet_id']] = len(body['questions'])
        require(counts[p['packet_id']] == p['question_count'], 'packet count')
    require(seen == {q['id'] for n, q in qs.items() if n != 0x3416}, 'queue complement')
    return counts


def audit_native(work, library, module, pe, stores):
    anchors = {0x59ad8: EXPLORER_GUID, 0x59b8a: EXPLORER_GUID, 0x51f8a: GUID,
               0x51f54: GUID, 0x51f68: GUID, 0x51c70: '330d4706-f2a0-4e4f-a369-b66fa8d54385',
               0x51c30: 'ef9fc172-a1b2-4693-b327-6d32fc416042',
               0x51c00: '587e72d7-cc50-4f79-8209-ca291fc1a10f',
               0x51ca0: 'b9d4c360-bcfb-4f9b-9298-53c136982258',
               0x43920: '09576e91-6d3f-11d2-8e39-00a0c969723b'}
    data = [{'module': MODULE, 'rva': pc, 'guid': guid} for pc, guid in anchors.items()]
    for i, addr in enumerate((0x30a3c, 0x30a60, 0x30a84)):
        data.append({'module': MODULE, 'rva': 0x59b08 + 8*i, 'value': addr, 'width': 8})
    for store, size, name_at in [(GUI, 0xe7, 0x3bfb8), (PHYS, 0xd54, 0x3bfd8), (VIRT, 0x18e4, 0x3bff8)]:
        s = stores[store]
        pos = s['offset'] - module['offset']
        require(s['guid'] == GUID and s['size'] == size and pe[pos] == 0x24
                and u16(pe, pos+18) == s['varstore_id'] and u16(pe, pos+20) == size
                and pe[pos+22:pos+s['length']] == s['name'].encode('ascii') + b'\0', 'store header')
        data.append({'module': MODULE, 'rva': name_at, 'utf16': s['name']})
        data.append({'module': MODULE, 'rva': pos+2, 'guid': GUID})
    checks = {'id': 'S57-RAID-SELECTORS', 'locations': [{'module': MODULE, 'windows': WINDOWS}],
              'data_checks': data, 'call_checks': [{'module': MODULE, 'rva': p, 'target_rva': t}
                                                  for p, t in CALLS.items()]}
    audit, = decode_windows(work, [checks], {MODULE: module}, library)
    ranges = audit['locations'][0]['ranges']
    require([tuple(r['rva']) for r in ranges] == WINDOWS
            and all(r['pe_offset'] == r['rva'][0] for r in ranges), 'inexact window boundary')
    require(all(any(start <= pc and pc+size <= end for start, end in WINDOWS)
                for items, size in ((REFS, 7), (CALLS, 5)) for pc in items), 'uncovered reference')
    for pc, target in REFS.items():
        require(pc+7+unpack_from('<i', pe, pc+3)[0] == target, f'RIP target mismatch {pc:#x}')
    for qid, dest in ((0x3416, 0x19fa3), (0x3422, 0x1a31c), (0x3423, 0x1a418)):
        index = pe[0x1b3e4 + qid - 0x3400]
        require(index < 20 and unpack_from('<I', pe, 0x1b394+4*index)[0] == dest,
                'callback jump table')
    # The static REF shares the first block but branches out before this store.
    require(unpack_from('<I', pe, 0x19bee)[0] == unpack_from('<I', pe, 0x1a44c)[0] == 0x3450
            and 0x1a459 + unpack_from('<i', pe, 0x1a455)[0] == 0x19c8e
            and pe[0x1a51c] == 15, 'separate level marker path')
    return {'ranges': ranges, 'instructions': sum(r['instruction_count'] for r in ranges),
            'direct_calls': len(CALLS), 'rip_targets': len(REFS), 'data_anchors': len(data),
            'jump_table_cases': 3, 'level_marker': {'dispatch_id': 0x3450,
                                                   'store_rva': 0x1a519, 'value': 15}}


# Scope begins after the store pointer has been acquired. Stop before any
# external calls. Each register below represents only the live value in this
# projection. Wider pointer registers are symbolic, never dereferenced.
LEVEL = (0x17990, 0x17ab5)
DISKS = ((0x1a5b1, 0x1a5f1), (0x1a66f, 0x1a6ad))
CONTROLLER = (0x1226f, 0x1229b)
SLICES = (LEVEL, *DISKS, CONTROLLER)


def instructions(path, pe):
    proc = subprocess.run(['objdump', '-dw', '-Mintel', str(path)], text=True,
                          capture_output=True, check=True, timeout=60)
    result = {}
    for line in proc.stdout.splitlines():
        match = re.match(r'^\s*([0-9a-f]+):\s*((?:[0-9a-f]{2} )+)\s+(\w+)\s+(.*)$', line)
        if not match:
            continue
        pc = int(match[1], 16)
        if not any(start <= pc < end for start, end in SLICES):
            continue
        raw = bytes.fromhex(match[2])
        require(pe[pc:pc+len(raw)] == raw, 'instruction bytes')
        op = match[3]
        args = match[4].split('#')[0].strip().split(',')
        if op.startswith('j'):
            require(len(raw) in (2, 5, 6), 'branch width')
            delta = int.from_bytes(raw[-1 if len(raw) == 2 else -4:], 'little', signed=True)
            require(pc+len(raw)+delta == int(args[0], 0), 'relative branch')
        result[pc] = (pc+len(raw), op, args)
    for start, end in SLICES:
        pc = start
        while pc < end:
            pc = result[pc][0]
        require(pc == end, 'slice extent')
    return result


def project(code, span, value, present=(), excluded=(), *, slot=0, active=0, count=0):
    """Only the flag, selection and two word outputs used in the tests."""
    start, end = span
    state = {'BYTE PTR [rdx+0x1]': value, 'BYTE PTR [rcx+0x1]': value,
             'BYTE PTR [r8+0x1]': value, 'r13b': 0}
    if span == CONTROLLER:
        state.update({'rdi': slot, 'bpl': 1, 'DWORD PTR [rcx+0x358]': active,
                      'BYTE PTR [rax+0x63]': count, 'BYTE PTR [rax+0x64]': value,
                      'BYTE PTR [rax+rdi*1+0x66]': 0})
    aliases = {'ax': 'eax', 'si': 'esi', 'bl': 'ebx', 'dl': 'edx', 'rax': 'eax'}
    # These loads resolve synthetic pointer bases, independent of the scalar
    # computation. The diagram records the original pointer chain.
    pointers = {0x1227a, 0x12294, 0x179ba, 0x179d1, 0x179ef, 0x179fd, 0x17a0b, 0x17a19, 0x17a20, 0x17a2e, 0x17a35}

    def get(key):
        if key.startswith('0x'):
            return int(key, 16)
        if key in ('BYTE PTR [rax+r8*1+0x43]', 'BYTE PTR [r9+rcx*1+0x43]'):
            return int(state['eax' if 'rax' in key else 'r9d'] in present)
        if key == 'BYTE PTR [r9+rcx*1+0x183]':
            return 4 if state['r9d'] in excluded else 0
        return state[aliases.get(key, key)]

    left = right = None
    pc = start
    for _ in range(1200):
        if pc == end:
            if span == CONTROLLER:
                return (state['BYTE PTR [rax+rdi*1+0x66]'], state['BYTE PTR [rax+0x63]'],
                        state['BYTE PTR [rax+0x64]'])
            if span == LEVEL:
                return (state['WORD PTR [rcx+0x8]'], state['WORD PTR [rdx+0xc]'],
                        state['BYTE PTR [rdx+0x3]'])
            return state['BYTE PTR [rcx+0x1]' if start == 0x1a5b1 else 'BYTE PTR [r8+0x1]']
        require(start <= pc < end, 'unexpected exit')
        here = pc
        pc, op, args = code[here]
        dst = args[0]
        if here in pointers:
            require(op == 'mov' and dst in ('rax', 'rcx') and args[1].startswith('QWORD PTR '),
                    'unexpected pointer load')
        elif op in ('mov', 'movzx'):
            state[dst] = get(args[1])
        elif op == 'xor' and dst == args[1]:
            state[dst] = 0
        elif op == 'add' and dst == 'BYTE PTR [rax+0x63]':
            state[dst] = (get(dst) + get(args[1])) & 255
        elif op == 'lea':
            src, delta = {'[rbx+0x2]': ('ebx', 2), '[r8+0x1]': ('r8b', 1),
                          '[r9+0x1]': ('r9b', 1)}[args[1]]
            state[dst] = get(src) + delta
            if dst in ('eax', 'ecx'):
                state[{'eax': 'al', 'ecx': 'cl'}[dst]] = state[dst] & 255
        elif op in ('cmp', 'sub', 'test'):
            left, right = map(get, args)
            if op == 'test':
                left, right = left & right, 0
            if op == 'sub':
                state[dst] = (left-right) & 0xffffffff
        elif op == 'jmp':
            pc = get(dst)
        elif op in ('je', 'jne', 'ja', 'jbe', 'jae'):
            require(left is not None, 'missing flags')
            if {'je': left == right, 'jne': left != right, 'ja': left > right, 'jbe': left <= right,
                'jae': left >= right}[op]:
                pc = get(dst)
        else:
            raise ValueError(f'unsupported projection at {here:#x}')
    raise ValueError('projection budget exhausted')


def cases(code):
    for value in range(256):
        expected = LEVELS.get(value, (None, 0, 0, 2))[1:]
        require(project(code, LEVEL, value) == expected, f'level {value}')
    sets = [(set(), set()), ({1}, {1}), ({16, 17, 32, 33, 64}, {16, 32, 64}),
            ({64}, set()), (set(range(1, 65)), set(range(1, 65, 2)))]
    for span in DISKS:
        for present, excluded in sets:
            eligible = present - excluded if span == DISKS[0] else present
            for value in range(256):
                expected = min((s for s in eligible if s >= value), default=1)
                require(project(code, span, value, present, excluded) == expected,
                        f'disk filter {span[0]:x} start {value}')
    controller_cases = 0
    for active in (0, 1, 16, 17, 18, 32, 63, 64, 0xffffffff):
        for slot in range(63):
            for value, count in ((0, 0), (7, 0), (0, 255), (255, 255)):
                expected = (1, (count+1) % 256, value or 1) if slot < active else (0, count, value)
                require(project(code, CONTROLLER, value, slot=slot, active=active, count=count)
                        == expected, f'controller slot {slot}, active {active}')
                controller_cases += 1
    return {'level_byte_inputs': 256, 'disk_inputs_per_filter': 256 * len(sets),
            'disk_filters': len(DISKS), 'controller_slot_cases': controller_cases,
            'total': 256 * (1 + len(DISKS) * len(sets)) + controller_cases}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path, help='prepare_handoff.py output')
    parser.add_argument('--llvm-library', type=Path, required=True)
    args = parser.parse_args()
    path = args.work / 'inventory/local-only/pe' / (DIGEST + '.efi')
    pe = path.read_bytes()
    require(sha(pe) == DIGEST, 'wrong RAIDXpert2 input')
    names = ('modules', 'packages', 'formsets', 'varstores', 'questions', 'conditions')
    tables = {name: unique(read(DB / (name + '.json')), 'id') for name in names}
    module = tables['modules'][MODULE]
    require(module['sha256'] == DIGEST and module['machine'] == 0x8664 and module['image_base'] == 0
            and module['offset'] == 0xe06440 and module['length'] == len(pe), 'wrong module')
    qs, conds, catalog = audit_catalog(tables, pe)
    report = {'status': 'OFFLINE_TESTED', 'interpretation': 'NEEDS_REVIEW',
              'scope': 'Pinned structure and bounded scalar projections. No firmware or device execution.',
              'module': MODULE, 'sha256': DIGEST, 'formset': FS,
              'catalog_sha256': {n: sha((DB / (n+'.json')).read_bytes()) for n in names},
              'early_package': check_explorer(tables, pe, module['offset']),
              'catalog': catalog, 'packet_questions': audit_queue(qs),
              'selection': check_selectors(qs, conds, pe),
              'native': audit_native(args.work, args.llvm_library.resolve(strict=True), module, pe,
                                     tables['varstores']),
              'projected_cases': cases(instructions(path, pe))}
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
