#!/usr/bin/env python3
"""Offline original 8051 leaf instructions versus reconstructed register operations."""
import argparse
import ctypes as c
import hashlib
import itertools
import json
from pathlib import Path
import random
import subprocess
import tempfile

from check_source_tree import FD, EC, need, pinned

ROOT = Path(__file__).resolve().parents[1]
HELPERS = {
    'add': (0x6d0e, 0x6d1b, '159d91f2c7780f77ed7133ab84fe9918f07d102bec45998f55220f3bf74e3287'),
    'and': (0x6e38, 0x6e45, '45c7b12267b8975db32fc206ef3a3b9a91dadc4de3dddccb05cc351b3f5a5ebf'),
    'or': (0x6e45, 0x6e52, '4ffde056e3f527af7fa6c183f128d98a2f71efa3ad7edd39692168756cb96649'),
    'xor': (0x6e52, 0x6e5f, 'f722924128d790f21823430db9de603b189dcd37afad888f782284b26c2189bd'),
    'not': (0x6e5f, 0x6e6c, 'c72ed76f1ecf2d938d7f6a3eec46742f162519a556dcead94349bbd7013e5880'),
    'neg': (0x6e6c, 0x6e7a, '0c57d30b1c6deafd014c9b00b21ed93b7baaeed28ab5d16e756ad4e7496eb3b7'),
    'shr': (0x6ea1, 0x6eb4, 'd2d2d8448d4a5c4bba0274a693d9e7659ba5af1188fb4b6c3a08458d5ddbdaf4'),
    'shl': (0x6eb4, 0x6ec7, '2c7d9ce850287f459635588c84662ddc624eee10e07f61aeabd31e79c57f3551'),
}


class State(c.Structure):
    _fields_ = [('r', c.c_uint8 * 8), ('a', c.c_uint8), ('cy', c.c_uint8)]


def interpret(code, initial):
    r, a, cy = list(initial[:8]), initial[8], initial[9]
    pc = 0
    visited = set()
    for _ in range(4096):
        need(0 <= pc < len(code), 'PC outside helper')
        visited.add(pc)
        op = code[pc]
        pc += 1
        n = op & 7
        if 0xe8 <= op <= 0xef:
            a = r[n]
        elif 0xf8 <= op <= 0xff:
            r[n] = a
        elif 0x28 <= op <= 0x2f or 0x38 <= op <= 0x3f:
            total = a + r[n] + (cy if op >= 0x38 else 0)
            a, cy = total & 255, total >> 8
        elif 0x98 <= op <= 0x9f:
            total = a - r[n] - cy
            a, cy = total & 255, int(total < 0)
        elif 0x48 <= op <= 0x4f:
            a |= r[n]
        elif 0x58 <= op <= 0x5f:
            a &= r[n]
        elif 0x68 <= op <= 0x6f:
            a ^= r[n]
        elif 0xc8 <= op <= 0xcf:
            a, r[n] = r[n], a
        elif op == 0xf4:
            a ^= 255
        elif op == 0xe4:
            a = 0
        elif op == 0xc3:
            cy = 0
        elif op == 0x13:
            a, cy = (a >> 1) | (cy << 7), a & 1
        elif op == 0x33:
            a, cy = ((a << 1) | cy) & 255, a >> 7
        elif op == 0x60 or 0xd8 <= op <= 0xdf:
            disp = int.from_bytes(code[pc:pc + 1], 'big', signed=True)
            pc += 1
            if op == 0x60:
                take = not a
            else:
                r[n] = (r[n] - 1) & 255
                take = bool(r[n])
            if take:
                pc += disp
        elif op == 0x22:
            need(pc == len(code), 'unexpected RET')
            return bytes(r + [a, cy]), visited
        else:
            raise ValueError(f'unsupported opcode {op:02x}')
    raise ValueError('instruction limit')


def cases(name):
    rng = random.Random(0x8051)
    edges = sorted({0, 1, 0xffffffff, 0xaaaaaaaa, 0x55555555, 0x7fffffff,
                    *(1 << n for n in range(32)), *((1 << n) - 1 for n in range(32))})
    def state(x, y, acc, cy):
        return y.to_bytes(4, 'big') + x.to_bytes(4, 'big') + bytes((acc, cy))
    if name in ('shr', 'shl'):
        for x, n in itertools.product(edges, range(256)):
            yield state(x, (n << 24) | 0x123456, n ^ 0xff, n & 1)
    else:
        for x, y in itertools.product(edges, repeat=2):
            yield state(x, y, (x ^ y) & 255, (x ^ y) & 1)
        # All byte pairs replicated in all four lanes; this is not every word pair.
        for x, y in itertools.product(range(256), repeat=2):
            yield state(x * 0x01010101, y * 0x01010101, x ^ y, (x ^ y) & 1)
    for _ in range(4096):
        yield state(rng.getrandbits(32), rng.getrandbits(32), rng.randrange(256), rng.randrange(2))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('fd', type=Path)
    args = p.parse_args()
    fd = pinned(args.fd, FD)
    image = fd[0x268370:0x288370]
    need(hashlib.sha256(image).hexdigest() == EC, 'wrong EC image')
    results = {}
    with tempfile.TemporaryDirectory(prefix='alu32-') as tmp:
        libs = []
        for flags in (['-O2'], ['-O0', '-fsanitize=undefined', '-fno-sanitize-recover=all']):
            path = Path(tmp) / f'model{len(libs)}.so'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-Wmissing-prototypes',
                            '-shared', '-fPIC', *flags, '-I', str(ROOT / 'include'),
                            str(ROOT / 'src/ec/common/alu32.c'), '-o', str(path)], check=True, timeout=30)
            libs.append(c.CDLL(str(path)))
        for name, (start, end, digest) in HELPERS.items():
            code = image[start:end]
            need(hashlib.sha256(code).hexdigest() == digest, 'wrong helper')
            functions = [getattr(lib, 'ec_u32_' + name) for lib in libs]
            for fn in functions:
                fn.argtypes, fn.restype = [c.POINTER(State)], None
            count, visited = 0, set()
            for initial in cases(name):
                expected, pcs = interpret(code, initial)
                visited.update(pcs)
                for fn in functions:
                    state = State.from_buffer_copy(initial)
                    fn(c.byref(state))
                    need(bytes(state) == expected, f'{name}: mismatch for {initial.hex()}')
                count += 1
            results[name] = {'start': start, 'end': end, 'sha256': digest,
                             'instruction_starts_visited': len(visited), 'cases_per_build': count}
    print(json.dumps({'ec_sha256': EC, 'helpers': results, 'builds_passed': 2,
                      'total_comparisons': 2 * sum(r['cases_per_build'] for r in results.values()),
                      'scope': 'finite selected register bank, A and CY projection; no AC/OV/parity, stack, interrupts, timing or hardware'}, indent=2))


if __name__ == '__main__':
    main()
