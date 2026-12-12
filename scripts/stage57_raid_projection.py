"""Bounded scalar projections of selected RAID instructions on synthetic cells.

Inputs are the checked objdump operands. Memory operands name separate cells.
No address dereference, calls, firmware execution or device access.
"""
from collections import Counter
from itertools import product
import re

from verify_setup_map import require

REGS = {}
for group in ('rax eax ax al', 'rbx ebx bx bl', 'rcx ecx cx cl', 'rdx edx dx dl',
              'rdi edi di dil', 'rsi esi si sil', 'rbp ebp bp bpl',
              *(f'r{i} r{i}d r{i}w r{i}b' for i in range(8, 16))):
    for name, bits in zip(group.split(), (64, 32, 16, 8)):
        REGS[name] = (group.split()[0], bits)
WIDTHS = {'BYTE': 8, 'WORD': 16, 'DWORD': 32, 'QWORD': 64}


def operand(text):
    if text.startswith('0x') or text == '1':
        return int(text, 16)
    if text in REGS:
        return REGS[text]
    if ' PTR [' in text:
        return (text, WIDTHS[text.split()[0]])
    raise ValueError('unknown scalar ' + text)


def prepare(code):
    """Translate only the call-free slices used below. Reject unmodeled forms."""
    ranges = [(0xa451, 0xa5fb), (0x16df2, 0x16e07), (0x235d9, 0x235e4),
              (0x235f2, 0x2360d), (0x23762, 0x23786), (0x9a98, 0x9ac7), (0x17f86, 0x17fa6), (0x130df, 0x131c7), (0x131d6, 0x13211),
              (0x132ec, 0x132f5), (0x134ef, 0x13539), (0x13550, 0x135d6),
              (0x1e716, 0x1e74f), (0x1e9b9, 0x1e9e5), (0x1ea09, 0x1ea0e),
              (0x2412c, 0x24159), (0x2677c, 0x267b1)]
    out = {}
    for start, stop in ranges:
        pc = start
        while pc < stop:
            end, text = code[pc]
            if text == 'ret':
                out[pc] = end, 'ret', None, None
                pc = end
                continue
            op, args = text.split(' ', 1)
            a, _, b = args.partition(',')
            if op == 'lea' and b.startswith('[rip+'):
                op, b = 'mov', end + int(b[5:-1], 16)
            elif op == 'lea':
                m = re.fullmatch(r'\[(\w+)([+-])(0x[0-9a-f]+|r\d+|rdx)(?:\*1)?\]', b)
                require(m is not None, 'lea form')
                b = (operand(m[1]), m[2], operand(m[3]))
            else:
                b = operand(b) if b else None
            out[pc] = end, op, operand(a), b
            pc = end
        require(pc == stop, 'slice end')
    return out


def project(rows, start, stops, state):
    """The only flags consumed here are unsigned comparison, zero, sign and BT carry."""
    def get(arg):
        if isinstance(arg, int):
            return arg
        key, bits = arg
        return state[key] & ((1 << bits) - 1)

    def put(arg, val):
        key, bits = arg
        mask = (1 << bits) - 1
        carry = state.get(key, 0) & ~mask if bits < 32 and key in REGS else 0
        state[key] = carry | (val & mask)

    pc = start
    flags = {}
    for _ in range(80):
        if pc in stops:
            return pc
        pc, op, a, b = rows[pc]
        if op == 'ret':
            require(None in stops, 'unexpected return')
            return None
        if op == 'jmp':
            pc = a
        elif op.startswith('j'):
            if flags[op[1:]]:
                pc = a
        elif op.startswith('cmov'):
            if flags[op[4:]]:
                put(a, get(b))
        elif op == 'setne':
            put(a, int(flags['ne']))
        elif op in ('mov', 'movzx'):
            put(a, get(b))
        elif op == 'lea':
            x, sign, y = b
            put(a, get(x) + (get(y) if sign == '+' else -get(y)))
        elif op == 'bt':
            flags = {'ae': not (get(a) & (1 << (get(b) % a[1])))}
        elif op == 'bts':
            put(a, get(a) | (1 << get(b)))
            flags = {}
        elif op in ('and', 'or', 'xor', 'shr', 'inc'):
            if op == 'inc':
                val = get(a) + 1
            elif op == 'and':
                val = get(a) & get(b)
            elif op == 'or':
                val = get(a) | get(b)
            elif op == 'xor':
                val = 0 if a == b else get(a) ^ get(b)
            else:
                val = get(a) >> get(b)
            put(a, val)
            flags = {}
        elif op in ('cmp', 'sub', 'test'):
            x, y = get(a), get(b)
            if op == 'test':
                x, y = x & y, 0
            if op == 'sub':
                put(a, x-y)
            flags = {'e': x == y, 'ne': x != y, 'a': x > y, 'be': x <= y,
                     'ae': x >= y, 'b': x < y, 's': bool((x-y) & (1 << (a[1]-1)))}
            flags['ns'] = not flags['s']
        else:
            raise ValueError('unexpected operation ' + op)
    raise ValueError('projection budget')


def shape(rows):
    cases, hits = 0, Counter()
    # All level bytes with representative matching and mismatched dimensions.
    # Also exhaust small dimensions for the seven levels with an IFR option.
    levels = (1, 2, 3, 4, 8, 11, 13)
    for level in range(256):
        dims = product(range(10), repeat=2) if level in levels else [(1, 1), (1, 2), (2, 2)]
        for a, b in sorted(set(dims) | {(255, 2), (1, 255), (0, 0)}):
            for n in (*range(11), 254, 255, 510):
                state = dict(rcx=level, rdx=n, r14=a, rbp=b, r10=1, r11=0, rdi=1)
                end = project(rows, 0x130df, (0x131c7, 0x134a1, 0x134a4), state)
                expected = {
                    1: 2 <= n <= 8 and (a,b) == (n,1),
                    2: n == 2 and (a,b) == (1,2),
                    3: 3 <= n <= 8 and (a,b) == (1,n),
                    4: n >= 4 and 2*a == n and b == 2,
                    8: 1 <= n <= 8,
                    11: 3 <= n <= 8 and (a,b) == (1,n),
                    13: n == 1 and (a,b) == (1,1),
                }.get(level, False)
                require((end == 0x131c7) == expected and
                        (end != 0x134a4 or (state['rdi'] & 255) == 0), 'level gate')
                cases += 1
                if expected:
                    hits[level] += 1
    return {'cases': cases, 'reaching_probe_by_level': dict(hits)}


def classes(rows):
    # One representative per presence set, then repetitions, boundaries and unknowns.
    known = (1, 2, 3, 4, 8)
    vectors = [tuple(t for i, t in enumerate((*known, 5)) if mask & (1 << i))
               for mask in range(64)]
    vectors.extend((i, i) for i in (*range(256), 0xffffffff))
    results = Counter()
    for vector in vectors:
        state = dict(r10=1, r15=0, r12=0, r13=0, r11=0, r9=0)
        state['QWORD PTR [rip+0x46f4b]'] = 0
        for d in ('80', '88', '90'):
            state['DWORD PTR [rsp+0x' + d + ']'] = 0
        for kind in vector:
            state['DWORD PTR [rdx+0x80]'] = kind
            project(rows, 0x134ef, (0x13539,), state)
        project(rows, 0x13550, (0x135d6,), state)
        result = state['BYTE PTR [rax+0x50]']
        require(result == int(len(set(vector)) != 1 or vector[0] not in known), 'class gate')
        results[result] += 1
    return {'cases': len(vectors), 'gui_0x50': dict(sorted(results.items()))}


def word_cases(rows):
    recognized, counts = [], Counter()
    for word in range(65536):
        state = {'WORD PTR [rcx+r10*1+0x8]': word, 'r8': 0}
        project(rows, 0x9a98, (0x9ab9,), state)
        if state['r8']:
            recognized.append(hex(word))
        tag = {'WORD PTR [rcx+rax*1+0x24]': word, 'r9': 512}
        project(rows, 0x2677c, (0x267b1,), tag)
        count = tag['rsi']
        require(count == {0:128, 1:128, 2:256, 3:512}.get(word, 0), 'tag units')
        counts[count] += 1
        # Sweep all tags and masks once each with distinct low bits in the destination.
        pack(rows, word, 65535-word, 0x12345678)
    require(recognized == ['0x1bf5', '0x1bf6', '0x1bf7', '0x1bf9', '0x1bfa', '0x1bfb', '0x1bfd'],
            'counted types')
    for flags, tag, seed in product((0, 4, 8, 12, 0xffff), (0, 1, 2, 3, 65535),
                                    (0, 0x40000000, 0x80000000, 0xffffffff)):
        pack(rows, flags, tag, seed)
    return {'type_cases': 65536, 'counted_types': recognized, 'tag_cases': 65536,
            'tag_units': dict(sorted(counts.items())), 'record_cases': 65536 + 100}


def pack(rows, flags, tag, seed):
    out = 'DWORD PTR [rdi+0x80]'
    state = {'WORD PTR [r14+0x26]': flags, 'WORD PTR [r14+0x24]': tag, out: seed}
    project(rows, 0x2412c, (0x24159,), state)
    require(state[out] == (seed | ((flags & 12) << 28))
            and state['DWORD PTR [rdi+0x110]'] == tag, 'record fields')


def boundaries(rows):
    small = (0, 1, 2, 3, 8, 254, 255, 65535)
    bounds, alternate, probe = Counter(), Counter(), Counter()
    for a, b, n in product(small, repeat=3):
        state = {'rdi': 1, 'r15': (a-1) & 65535, 'rbp': (b-1) & 65535,
                 'QWORD PTR [rip+0x3bd79]': 0, 'DWORD PTR [r12+0x338]': n}
        end = project(rows, 0x1e716, (0x1ed98, 0x1e74f), state)
        require((end == 0x1e74f) == all(1 <= (x-1) % 65536 <= n for x in (a,b)), 'index gate')
        bounds[hex(end)] += 1
    sizes = (0, 1, 8191, 8192, 8193, 204799, 204800, 204801, 2**32, 2**64-1)
    for saved, size in product(sizes, repeat=2):
        state = {'rdi': 1, 'rcx': 0, 'QWORD PTR [r12]': size, 'QWORD PTR [r14]': saved,
                 'BYTE PTR [rsp+0xb0]': 0}
        end = project(rows, 0x1e9b9, (0x1ea5b, 0x1ea0e, 0x1e9e5), state)
        want = 0x1e9e5 if saved == 0 else (0x1ea5b if saved == size else 0x1ea0e)
        require(end == want and state['QWORD PTR [r14]'] ==
                (saved if want == 0x1ea0e else size // 8192 * 8192), 'alternate size')
        alternate[hex(end)] += 1
        for status in (0, 1, 2, 0x58, 0x10001, 0xffff):
            state = {'rax': status, 'rsi': saved, 'QWORD PTR [rip+0x472b3]': 0,
                     'QWORD PTR [rax+0x390]': 0, 'QWORD PTR [rcx]': size}
            end = project(rows, 0x131d6, (0x13211, 0x132f5, 0x1347e, 0x1349e), state)
            ok = status % 65536 == 1
            want = (0x1349e if not ok or size < 204800 else 0x13211 if saved < 204800
                    else 0x132f5 if saved > size else 0x1347e)
            require(end == want and state['QWORD PTR [rcx]'] == (saved if ok else size),
                    'probe status or size')
            probe[hex(end)] += 1
    return {'index_cases': sum(bounds.values()), 'index_exits': dict(bounds),
            'alternate_size_cases': sum(alternate.values()), 'alternate_size_exits': dict(alternate),
            'probe_cases': sum(probe.values()), 'probe_exits': dict(probe)}


def count_gate(rows):
    # Only counts for which the byte index can reach the loop's exclusive bound.
    field = 'BYTE PTR [rbx+0x44]'
    exits = Counter()
    for n in range(255):
        for hits in sorted({0, n//2, n}):
            state = {'rdx': n+1, 'r8': 0, 'r9': 1}
            for i in range(1, n+1):
                state['WORD PTR [rcx+r10*1+0x8]'] = 0x1bfd if i <= hits else 0x1bf8
                end = project(rows, 0x9a98, (0x9a8d, 0x9ac7), state)
                require(end == (0x9a8d if i < n else 0x9ac7) and state['r9'] == i+1, 'loop bound')
            result = state['rax'] & 255 if n else 0
            require(result == hits, 'type total')
            for flag in (0, 1, 2, 255):
                state = {'rax': result, 'rdi': 0, field: flag,
                         'QWORD PTR [rip+0x4250f]': 0, 'DWORD PTR [rax+0x338]': n}
                end = project(rows, 0x17f86, (0x17fa6, 0x17feb), state)
                require(state[field] == (flag if hits < n else 0)
                        and (end == 0x17feb) == bool(flag and hits < n), 'count veto')
                exits[hex(end)] += 1
    return {'cases': sum(exits.values()), 'limit_inclusive': [0, 254], 'exits': dict(exits)}


def display(rows, pe):
    def label(offset, expected):
        raw = (expected + '\0').encode('utf-16le')
        require(pe[offset:offset+len(raw)] == raw, 'display text')

    labels = ['Unknown', 'RAID0', 'RAID1', 'RAID5', 'RAID10', 'RAID50', 'RAID1N',
              'RAID10N', 'Volume', 'ATAPI', 'Non-RAID', 'RAID6', 'RAID60', 'RAIDAble',
              None, 'RAIDTIER']
    tag_labels = ['Unknown', '64KB', '128KB', '256KB']
    for i, text in enumerate(tag_labels):
        at = 0x3dc70 + 8*i
        label(int.from_bytes(pe[at:at+8], 'little'), text)
    seen, cases = {}, 0
    for kind, a, b in product((*range(0x1bf4, 0x1bff), 0, 65535), (0, 1, 2, 255), (0, 1, 2, 3, 255)):
        level = {0x1bf5: 3 if a == 1 else 5,
                 0x1bf6: 1 if b == 1 else (2 if a == 1 else 4) if b == 2 else (6 if a == 1 else 7),
                 0x1bf7: 8, 0x1bf8: 9, 0x1bf9: 10, 0x1bfa: 11 if a == 1 else 12,
                 0x1bfb: 13, 0x1bfd: 15}.get(kind, 0)
        state = {'WORD PTR [r8+0x8]': kind, 'BYTE PTR [r8+0xa]': a,
                 'BYTE PTR [r8+0xb]': b, 'rdx': 1, 'DWORD PTR [rdx]': 0xffffffff}
        project(rows, 0xa451, (None,), state)
        require(state['DWORD PTR [rdx]'] == level, 'display level')
        label(state['rax'], labels[level])
        state = {'WORD PTR [rbx+0x8]': kind, 'DWORD PTR [rsp+0x88]': level}
        end = project(rows, 0x16df2, (0x16e07, 0x16e31), state)
        require((end == 0x16e31) == (kind in (0x1bf9, 0x1bfd)), 'tag display branch')
        seen[level] = labels[level]
        cases += 1
    return {'cases': cases, 'observed_labels': dict(sorted(seen.items())), 'tag_labels': tag_labels}


def restore(rows):
    """Join only the checked export/import fields. Keep helper calls outside the model."""
    def fixture(tag, mask, output_seed, working_seed):
        record = {'WORD PTR [r14+0x26]': mask, 'WORD PTR [r14+0x24]': tag,
                  'DWORD PTR [rdi+0x80]': output_seed}
        project(rows, 0x2412c, (0x24159,), record)
        working = {'rbp': 1, 'WORD PTR [rbx+0x110]': record['DWORD PTR [rdi+0x110]'] & 65535,
                   'DWORD PTR [rbx+0x80]': record['DWORD PTR [rdi+0x80]'],
                   'WORD PTR [rdi+0x26]': working_seed}
        project(rows, 0x235d9, (0x235e4,), working)
        project(rows, 0x235f2, (0x2360d, 0x2361a), working)
        project(rows, 0x23762, (0x23786,), working)
        require(working['WORD PTR [rdi+0x24]'] == (tag or 1), 'import tag')
        want = working_seed | (mask & 12) | ((output_seed >> 28) & 12)
        require(working['WORD PTR [rdi+0x26]'] == want, 'import flags')

    for tag in range(65536):
        fixture(tag, tag ^ 0xaaaa, 0, 0)
    seeds = list(product((0, 1, 2, 3, 65535), (0, 4, 8, 12, 65535),
                         (0, 1 << 30, 1 << 31, 0xffffffff), (0, 4, 8, 0xffff)))
    for inputs in seeds:
        fixture(*inputs)
    return {'cases': 65536 + len(seeds), 'seed_matrix_cases': len(seeds),
            'tag_zero_becomes': 1, 'policy_mask': 12}
