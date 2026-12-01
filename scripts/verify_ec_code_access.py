#!/usr/bin/env python3
"""Check CODE loads and indexed DPTR arithmetic against bounded original opcodes."""
import argparse
import ctypes as c
import itertools
import json
from pathlib import Path
import random
import subprocess
import tempfile

from verify_ec_compare import FD, EC, ROOT, State, pinned

HELPERS = {
    'ec_code_load_r4': (0x6ef3, 0x6f03, '8aa6e03b5cc264c253e6f55b8da58558b87e900160f1d91f61139129c0b216ba'),
    'ec_code_load_r0': (0x6f0f, 0x6f1f, '7648ee85ec906925a38ec11a09e68a1e7a6848bea148219e7aa5a09c2a5ce23f'),
    'ec_dptr_add_product': (0x6f5c, 0x6f68, '5ae73a763515fd252bef899128e6d453b45d853ddc8d1f84751db497b4d532c1'),
}


def interpret(code, view, initial, dptr):
    r, a, b, psw = list(initial[:8]), *initial[8:]
    direct = {0x82: dptr & 255, 0x83: dptr >> 8}
    pc = steps = 0
    while pc < len(code):
        op = code[pc]
        pc += 1
        steps += 1
        if op == 0xe4:
            a = 0
        elif op == 0x74:
            a = code[pc]
            pc += 1
        elif op == 0x93:
            a = view[((direct[0x83] << 8) + direct[0x82] + a) & 65535]
        elif 0xf8 <= op <= 0xff:
            r[op & 7] = a
        elif op == 0xa4:
            product = a * b
            a, b = product & 255, product >> 8
            psw = (psw & 0x7b) | (int(bool(b)) << 2)
        elif op in (0x25, 0x35):
            operand = direct[code[pc]]
            pc += 1
            carry = psw >> 7 if op == 0x35 else 0
            total = a + operand + carry
            signed = (a ^ 128) + (operand ^ 128) - 256 + carry
            psw = (psw & 0x3b) | ((total >> 8) << 7) | (int((a & 15) + (operand & 15) + carry > 15) << 6) | (int(not -128 <= signed <= 127) << 2)
            a = total & 255
        elif op == 0xe5 and code[pc] == 0xf0:
            a = b
            pc += 1
        elif op == 0xf5:
            if code[pc] not in direct:
                raise ValueError('unexpected direct store')
            direct[code[pc]] = a
            pc += 1
        elif op == 0x22 and pc == len(code):
            return bytes(r + [a, b, (psw & 254) | (a.bit_count() & 1)]), (direct[0x83] << 8) | direct[0x82], steps
        else:
            raise ValueError(f'unsupported opcode {op:02x}')
    raise ValueError('no terminal RET')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('fd', type=Path)
    args = p.parse_args()
    image = pinned(pinned(args.fd.read_bytes(), FD)[0x268370:0x288370], EC)
    views = [image[:0x8000] + image[i:i + 0x8000] for i in (0x8000, 0x10000, 0x18000)]
    rng = random.Random(0x6f5c)
    results = {}
    with tempfile.TemporaryDirectory(prefix='code-access-') as tmp:
        libraries = []
        for flags in (['-O2'], ['-O0', '-fsanitize=undefined', '-fno-sanitize-recover=all']):
            path = Path(tmp) / f'code{len(libraries)}.so'
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-Wmissing-prototypes', '-shared', '-fPIC', *flags, '-I', str(ROOT / 'include'), str(ROOT / 'src/ec/common/code_access.c'), '-o', str(path)], check=True, timeout=30)
            libraries.append(c.CDLL(str(path)))
        for name, (start, end, digest) in HELPERS.items():
            original = pinned(image[start:end], digest)
            functions = [getattr(lib, name) for lib in libraries]
            count = 0
            if name.startswith('ec_code_load'):
                for fn in functions:
                    fn.argtypes, fn.restype = [c.POINTER(State), c.POINTER(c.c_uint8), c.c_uint16], None
                for view in views:
                    buffer = (c.c_uint8 * 65536).from_buffer_copy(view)
                    for dptr in range(65536):
                        initial = bytes(rng.randrange(256) for _ in range(11))
                        expected, unchanged, steps = interpret(original, view, initial, dptr)
                        if unchanged != dptr:
                            raise ValueError('unexpected DPTR modification')
                        for fn in functions:
                            state = State.from_buffer_copy(initial)
                            fn(c.byref(state), buffer, dptr)
                            if bytes(state) != expected:
                                raise ValueError('CODE load mismatch')
                        count += 1
                    if bytes(buffer) != view:
                        raise ValueError('CODE buffer modified')
            else:
                for fn in functions:
                    fn.argtypes, fn.restype = [c.POINTER(State), c.c_uint16], c.c_uint16
                edges = (0, 1, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xfffe, 0xffff)
                cases = itertools.chain(itertools.product(range(256), range(256), edges),
                                        ((rng.randrange(256), rng.randrange(256), rng.randrange(65536)) for _ in range(8192)))
                for a, b, dptr in cases:
                    initial = bytes(rng.randrange(256) for _ in range(8)) + bytes((a, b, rng.randrange(256)))
                    expected, pointer, steps = interpret(original, b'', initial, dptr)
                    if pointer != (dptr + a * b) & 65535:
                        raise ValueError('independent wide arithmetic mismatch')
                    for fn in functions:
                        state = State.from_buffer_copy(initial)
                        if fn(c.byref(state), dptr) != pointer or bytes(state) != expected:
                            raise ValueError('DPTR product mismatch')
                    count += 1
            results[name] = dict(start=start, end=end, sha256=digest, instruction_count=steps, cases_per_build=count)
    print(json.dumps(dict(ec_sha256=EC, helpers=results, builds_passed=2,
                          comparisons_total=2 * sum(x['cases_per_build'] for x in results.values()),
                          scope='selected R0..R7, A, B, final PSW and DPTR; fixed CODE views, synthetic arithmetic; no stack, timing, interrupts or hardware'), indent=2))


if __name__ == '__main__':
    main()
