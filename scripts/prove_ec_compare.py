#!/usr/bin/env python3
"""Prove the decoded compare-helper state projection against wide BV subtraction.

This is a symbolic instruction-model proof, not a proof of compiled C or hardware.
"""
import argparse
import ctypes as c
import hashlib
import json
from pathlib import Path

from verify_ec_compare import FD, EC, HELPERS, pinned

Z3 = '7accc397d4ac387468b09489bdaff9d82bfac4ca6a7e339b8fbb2167edf9c1c0'


def bv(n, width=8):
    return f'(_ bv{n} {width})'


def bit(x, n):
    return f'((_ extract {n} {n}) {x})'


def parity(x):
    return '(bvxor ' + ' '.join(bit(x, n) for n in range(8)) + ')'


def formula(code, signed):
    lines = ['(set-logic QF_BV)', '(set-option :timeout 30000)']
    inputs = [f'r{i}' for i in range(8)] + ['acc', 'breg', 'psw']
    lines.extend(f'(declare-fun {name} () (_ BitVec 8))' for name in inputs)
    counter = 0

    def define(expr, width=8):
        nonlocal counter
        counter += 1
        name = f't{counter}'
        lines.append(f'(define-fun {name} () (_ BitVec {width}) {expr})')
        return name

    r = inputs[:8]
    a, b, p = inputs[8:]
    pc = 0
    while pc < len(code):
        op = code[pc]
        pc += 1
        if 0xe8 <= op <= 0xef:
            a = r[op & 7]
        elif 0x98 <= op <= 0x9f:
            operand = r[op & 7]
            carry = bit(p, 7)
            # Each borrow is the top bit of a subtraction one bit wider
            # than the original lane. This is distinct from the C predicates.
            def borrow(width):
                x = f'((_ extract {width-1} 0) {a})'
                y = f'((_ extract {width-1} 0) {operand})'
                expr = f'(bvsub (bvsub ((_ zero_extend 1) {x}) ((_ zero_extend 1) {y})) ((_ zero_extend {width}) {carry}))'
                return bit(define(expr, width + 1), width)
            cy, ac, into7 = borrow(8), borrow(4), borrow(7)
            p = define(f'(bvor (bvand {p} #x3b) (concat {cy} {ac} #b000 (bvxor {cy} {into7}) #b00))')
            a = define(f'(bvsub (bvsub {a} {operand}) ((_ zero_extend 7) {carry}))')
        elif op in (0xf5, 0x42, 0x45) and code[pc] == 0xf0:
            pc += 1
            if op == 0xf5:
                b = a
            elif op == 0x42:
                b = define(f'(bvor {b} {a})')
            else:
                a = define(f'(bvor {a} {b})')
        elif op == 0x64:
            a = define(f'(bvxor {a} {bv(code[pc])})')
            pc += 1
        elif 0xc8 <= op <= 0xcf:
            a, r[op & 7] = r[op & 7], a
        elif op == 0x22 and pc == len(code):
            break
        else:
            raise ValueError('unexpected opcode')
    else:
        raise ValueError('no terminal RET')
    p = define(f'(bvor (bvand {p} #xfe) ((_ zero_extend 7) {parity(a)}))')
    lhs, rhs = '(concat r0 r1 r2 r3)', '(concat r4 r5 r6 r7)'
    if signed:
        lhs, rhs = f'(bvxor {lhs} #x80000000)', f'(bvxor {rhs} #x80000000)'
    lhs, rhs = define(lhs, 32), define(rhs, 32)
    wide = define(f'(bvsub (bvsub ((_ zero_extend 1) {lhs}) ((_ zero_extend 1) {rhs})) ((_ zero_extend 32) {bit("psw", 7)}))', 33)
    low = define(f'(bvor ((_ extract 7 0) {wide}) ((_ extract 15 8) {wide}) ((_ extract 23 16) {wide}))')
    high = define(f'((_ extract 31 24) {wide})')
    expected_a = define(f'(bvor {high} {low})')
    cy = bit(wide, 32)
    ac = bit(f'(bvxor {lhs} {rhs} ((_ extract 31 0) {wide}))', 28)
    ov = bit(f'(bvand (bvxor {lhs} {rhs}) (bvxor {lhs} ((_ extract 31 0) {wide})))', 31)
    expected_p = define(f'(bvor (bvand psw #x3a) (concat {cy} {ac} #b000 {ov} #b0 {parity(expected_a)}))')
    expected_r = inputs[:8]
    if signed:
        expected_r[0] = '(bvxor r4 #x80)'
    equalities = [f'(= {x} {y})' for x, y in zip(r + [a, b, p], expected_r + [expected_a, low, expected_p])]
    lines.extend(['(assert (not (and ' + ' '.join(equalities) + ')))', '(check-sat)'])
    return '\n'.join(lines) + '\n'


def solve(library, query):
    cfg = library.Z3_mk_config()
    context = library.Z3_mk_context(cfg)
    library.Z3_del_config(cfg)
    try:
        return library.Z3_eval_smtlib2_string(context, query.encode('ascii')).decode('ascii').strip()
    finally:
        library.Z3_del_context(context)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('fd', type=Path)
    p.add_argument('z3_library', type=Path)
    args = p.parse_args()
    image = pinned(pinned(args.fd.read_bytes(), FD)[0x268370:0x288370], EC)
    pinned(args.z3_library.read_bytes(), Z3)
    library = c.CDLL(str(args.z3_library.resolve()))
    for name, types, restype in [('Z3_mk_config', [], c.c_void_p), ('Z3_mk_context', [c.c_void_p], c.c_void_p), ('Z3_del_config', [c.c_void_p], None), ('Z3_del_context', [c.c_void_p], None), ('Z3_eval_smtlib2_string', [c.c_void_p, c.c_char_p], c.c_char_p)]:
        fn = getattr(library, name)
        fn.argtypes, fn.restype = types, restype
    results = {}
    for name, (start, end, digest) in HELPERS.items():
        query = formula(pinned(image[start:end], digest), name == 'ec_i32_compare')
        result = solve(library, query)
        if result != 'unsat':
            raise ValueError(f'{name}: {result}')
        # Check that the equality assertion is satisfiable (non-vacuity).
        negative = query.replace('(assert (not (and ', '(assert (and ', 1).replace(')))\n(check-sat)', '))\n(check-sat)', 1)
        if solve(library, negative) != 'sat':
            raise ValueError('proof sanity check failed')
        results[name] = dict(result=result, formula_sha256=hashlib.sha256(query.encode('ascii')).hexdigest(), equality_satisfiable=True)
    print(json.dumps(dict(ec_sha256=EC, z3_sha256=Z3, helpers=results,
                          scope='symbolically decoded straight-line opcodes versus independent 33-bit subtraction and flag identities; all input bit patterns in selected projection; not compiled C, CPU stack or hardware proof'), indent=2))


if __name__ == '__main__':
    main()
