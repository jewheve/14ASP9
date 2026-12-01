#!/usr/bin/env python3
"""Offline differential check of two common 8051 compare helpers, including PSW."""
import argparse
import ctypes as c
import hashlib
import itertools
import json
from pathlib import Path
import random
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FD = '5fc3f0eab82755b04b6cf98398281c72f21c7af83a5430666e925e3201a88dff'
EC = 'b9145f23558549d16489fce4279b498d5f45049539584c6d8f117a2f1e638a5c'
HELPERS = {
    'ec_i32_compare': (0x6e7a, 0x6e90, '87bc13421bd48c71fa383558e78ab3bd57fd39b58282a52af89ed30d4e9e02f7'),
    'ec_u32_compare': (0x6e90, 0x6ea1, '03eea7c0225cd3cfc074309955082c4c1890c5eec9289fe5a397a9ad2c761090'),
}


class State(c.Structure):
    _fields_ = [('r', c.c_uint8 * 8), ('a', c.c_uint8), ('b', c.c_uint8), ('psw', c.c_uint8)]


def pinned(data, expected):
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError('input digest mismatch')
    return data


def interpret(code, initial):
    """Restricted opcode interpreter; sign overflow via signed arithmetic."""
    r, a, b, psw = list(initial[:8]), *initial[8:]
    pc = steps = 0
    while pc < len(code):
        op = code[pc]
        pc += 1
        steps += 1
        if 0xe8 <= op <= 0xef:
            a = r[op & 7]
        elif 0x98 <= op <= 0x9f:
            operand, carry = r[op & 7], psw >> 7
            difference = a - operand - carry
            signed = (a ^ 128) - (operand ^ 128) - carry
            psw = (psw & 0x3b) | (int(difference < 0) << 7) | (int((a & 15) - (operand & 15) - carry < 0) << 6) | (int(not -128 <= signed <= 127) << 2)
            a = difference & 255
        elif op in (0xf5, 0x42, 0x45) and code[pc] == 0xf0:
            pc += 1
            if op == 0xf5:
                b = a
            elif op == 0x42:
                b |= a
            else:
                a |= b
        elif op == 0x64:
            a ^= code[pc]
            pc += 1
        elif 0xc8 <= op <= 0xcf:
            a, r[op & 7] = r[op & 7], a
        elif op == 0x22 and pc == len(code):
            return bytes(r + [a, b, (psw & 254) | (a.bit_count() & 1)]), steps
        else:
            raise ValueError(f'unexpected opcode {op:02x}')
    raise ValueError('missing terminal RET')


def states():
    rng = random.Random(0x6e7a)
    edges = sorted({0, 1, 0xffffffff, 0xaaaaaaaa, 0x55555555, 0x7fffffff,
                    *(1 << n for n in range(32)), *((1 << n) - 1 for n in range(32))})
    def state(lhs, rhs, carry):
        return lhs.to_bytes(4, 'big') + rhs.to_bytes(4, 'big') + bytes((rng.randrange(256), rng.randrange(256), (rng.randrange(128) | (carry << 7))))
    for lhs, rhs, carry in itertools.product(edges, edges, (0, 1)):
        yield state(lhs, rhs, carry)
    # Exhaust every pair of high bytes with both possible lower-word borrows.
    for lhs, rhs, borrow in itertools.product(range(256), range(256), (0, 1)):
        yield state(lhs << 24, rhs << 24, borrow)
    for _ in range(8192):
        yield state(rng.getrandbits(32), rng.getrandbits(32), rng.randrange(2))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('fd', type=Path)
    args = p.parse_args()
    image = pinned(pinned(args.fd.read_bytes(), FD)[0x268370:0x288370], EC)
    results = {}
    with tempfile.TemporaryDirectory(prefix='ec-compare-') as tmp:
        libs = []
        for flags in (['-O2'], ['-O0', '-fsanitize=undefined', '-fno-sanitize-recover=all']):
            path = Path(tmp) / f'compare{len(libs)}.so'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-Wmissing-prototypes', '-shared', '-fPIC', *flags, '-I', str(ROOT / 'include'), str(ROOT / 'src/ec/common/compare32.c'), '-o', str(path)], check=True, timeout=30)
            libs.append(c.CDLL(str(path)))
        for name, (start, end, digest) in HELPERS.items():
            code = pinned(image[start:end], digest)
            functions = [getattr(lib, name) for lib in libs]
            for fn in functions:
                fn.argtypes, fn.restype = [c.POINTER(State)], None
            count = 0
            for initial in states():
                expected, steps = interpret(code, initial)
                lhs, rhs = int.from_bytes(initial[:4], 'big'), int.from_bytes(initial[4:8], 'big')
                if name == 'ec_i32_compare':
                    lhs ^= 0x80000000
                    rhs ^= 0x80000000
                diff = lhs - rhs - (initial[10] >> 7)
                if (expected[10] >> 7) != (diff < 0) or (expected[8] == 0) != ((diff & 0xffffffff) == 0):
                    raise ValueError('independent wide arithmetic mismatch')
                for fn in functions:
                    state = State.from_buffer_copy(initial)
                    fn(c.byref(state))
                    if bytes(state) != expected:
                        raise ValueError(f'{name}: mismatch for {initial.hex()}')
                count += 1
            results[name] = dict(start=start, end=end, sha256=digest, instruction_count=steps, cases_per_build=count)
    print(json.dumps(dict(ec_sha256=EC, helpers=results, builds_passed=2,
                          comparisons_total=2 * sum(x['cases_per_build'] for x in results.values()),
                          scope='selected R0..R7, A, B and final PSW; no stack, timing, interrupts or hardware'), indent=2))


if __name__ == '__main__':
    main()
