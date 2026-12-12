"""Bounded integer projections for the PSCN24WW RAID selection study.

Only normalized operands from the listed, already checked windows are accepted.
Pointers are offsets into synthetic data. No image bytes, host addresses, device
operations, native execution or indirect control transfers enter these fixtures.
"""
from functools import lru_cache
import re

from stage57_raid_projection import REGS, WIDTHS
from verify_setup_map import require

MASK = (1 << 64) - 1
S, G, P, V, D, B, T, VALUE = 0x1000, 0x2000, 0x3000, 0x4000, 0x5000, 0xe000, 0x14000, 0x15b00
STACK = 0x19000
ROOTS = {0x5a4a0: S, 0x5a500: G, 0x5a510: P, 0x5a4e0: V, 0x5a4b8: 0x15b10}
REG = {**REGS, 'rsp': ('rsp', 64)}
# Extra regions cover isolated class, output-status and cursor decisions.
SLICES = ((0xa43c, 0xa5fb), (0xa960, 0xac4c), (0xacdc, 0xb01f),
          (0x124ac, 0x1250c), (0x12543, 0x1259f), (0x131c7, 0x1347e),
          (0x13618, 0x13758), (0x13e0c, 0x13e9c), (0x1547c, 0x15615),
          (0x17288, 0x1781b), (0x17cac, 0x17ef4), (0x19d35, 0x19d3c),
          (0x1a0af, 0x1a168), (0x1af63, 0x1af76), (0x1aff6, 0x1b307),
          (0x1c45f, 0x1c6ff), (0x1c944, 0x1c96e), (0x21171, 0x21188),
          (0x24ef4, 0x24f02), (0x24fd9, 0x24fe0), (0x25169, 0x25177),
          (0x252d3, 0x252da), (0x25319, 0x25353), (0x2536f, 0x25389),
          (0x28908, 0x28998))


@lru_cache(maxsize=512)
def parse(arg):
    if arg in REG:
        return REG[arg]
    if '[' not in arg:
        return int(arg, 0)
    prefix, expression = arg[:-1].split('[')
    width = WIDTHS[prefix.split()[0]] if prefix else 0
    parts = re.fullmatch(r'(\w+)(?:\+(\w+)\*([12]))?([+-]0x[0-9a-f]+)?', expression)
    require(parts is not None, 'address form ' + arg)
    base, index, scale, offset = parts.groups()
    return (base, index, int(scale or 0), int(offset or '0', 0)), width


def prepare(code, slices=SLICES):
    rows = {}
    for start, stop in slices:
        pc = start
        while pc < stop:
            end, op = code[pc]
            name, _, args = op.partition(' ')
            rows[pc] = end, name, tuple(parse(a) for a in args.split(',') if a)
            require(pc < end <= stop, 'slice boundary')
            pc = end
    return rows


class Cells:
    """Only fixture fields and stack cells. Non-input bytes start at zero."""

    def __init__(self, rows, n=48, slots=22):
        self.rows = rows
        self.data = bytearray(STACK + 0x200)
        self.reg = {name: 0 for name, _ in REG.values()}
        self.reg['rsp'] = STACK
        self.roots = ROOTS.copy()
        self.flags = {}
        self.calls = []
        self.results = {0x13044: 1, 0x9a6c: 0, 0x1edf4: 1, 0x23e38: 1}
        self.provider_results = []
        self.capacity = 0
        self.budget = 60000
        for offset, pointer in ((0x380, T), (0x390, D), (0x398, B)):
            self.put(S+offset, pointer)
        for offset, count in ((0x338, n), (0x34c, slots), (0x350, slots)):
            self.put(S+offset, count, 4)

    def get(self, pos, size=8):
        if pos in self.roots:
            require(size == 8, 'pointer width')
            return self.roots[pos]
        require(0 <= pos <= len(self.data)-size, 'unmapped fixture read')
        return int.from_bytes(self.data[pos:pos+size], 'little')

    def put(self, pos, value, size=8):
        if pos == 0x5a518 and size == 2 and value == 0:
            return  # scratch word cleared on the two modes under test
        if pos == 0x5a4b8:
            require(size == 8, 'current pointer width')
            self.roots[pos] = value
            return
        require(0 <= pos <= len(self.data)-size, 'unmapped fixture write')
        self.data[pos:pos+size] = value.to_bytes(size, 'little')

    def address(self, key):
        base, index, scale, offset = key
        return (self.reg[base] + (self.reg[index]*scale if index else 0) + offset) & MASK

    def read(self, arg):
        if isinstance(arg, int):
            return arg
        key, bits = arg
        if isinstance(key, str):
            return self.reg[key] & ((1 << bits)-1)
        return self.get(self.address(key), bits//8)

    def write(self, arg, value):
        key, bits = arg
        mask = (1 << bits)-1
        if isinstance(key, str):
            self.reg[key] = (self.reg[key] & ~mask if bits < 32 else 0) | (value & mask)
        else:
            self.put(self.address(key), value & mask, bits//8)

    def call(self, pc, target):
        r = self.reg
        self.calls.append(pc)
        if target in (0xa43c, 0xa960, 0x1547c, 0x17288, 0x173ec, 0x17cac, 0x28908):
            sp = r['rsp']
            r['rsp'] -= 8
            self.run(target)
            require(r['rsp'] == sp-8, 'stack balance')
            r['rsp'] = sp
        elif target == 0x36458:
            a, n = r['rcx'], r['rdx']
            require(0 <= a <= len(self.data)-n and n <= 4096, 'clear span')
            self.data[a:a+n] = bytes(n)
            r['rax'] = a
        elif target in (0x115d0, 0x2b540):
            r['rax'] = self.provider_results.pop(0)
        elif target in self.results:
            if target == 0x1edf4:
                require(r['rcx'] == r['rdx'] == self.get(D) == 0, 'size probe arguments')
                self.put(D, self.capacity)
            r['rax'] = self.results[target]
        else:
            require(target in (0x4af4, 0x2fb74), 'unmodeled call')
        self.flags = {}

    def run(self, pc, stops=()):
        r, read, write = self.reg, self.read, self.write
        while pc not in stops:
            require(self.budget > 0, 'projection budget')
            self.budget -= 1
            end, op, args = self.rows[pc]
            r['rip'] = end
            if op == 'ret':
                require(not stops, 'early return')
                return pc
            if op == 'cdqe':
                value = r['rax'] & 0xffffffff
                r['rax'] = ((value ^ (1 << 31)) - (1 << 31)) & MASK
                pc = end
                continue
            a = args[0]
            if op == 'call':
                self.call(pc, a)
            elif op == 'push':
                r['rsp'] -= 8
                self.put(r['rsp'], read(a))
            elif op == 'pop':
                write(a, self.get(r['rsp']))
                r['rsp'] += 8
            elif op.startswith('j'):
                if op == 'jmp' or self.flags[op[1:]]:
                    end = a
            elif op in ('mov', 'movzx', 'movabs'):
                write(a, read(args[1]))
            elif op == 'movsxd':
                value = read(args[1])
                write(a, (value ^ (1 << 31)) - (1 << 31))
            elif op == 'lea':
                write(a, self.address(args[1][0]))
            elif op in ('cmp', 'sub', 'test'):
                x, y = read(a), read(args[1])
                if op == 'test':
                    x, y = x & y, 0
                sign = 1 << (a[1]-1)
                self.flags = {'e': x == y, 'ne': x != y, 'b': x < y, 'be': x <= y,
                              'ae': x >= y, 'a': x > y, 'l': (x ^ sign) < (y ^ sign),
                              'ge': (x ^ sign) >= (y ^ sign)}
                if op == 'sub':
                    write(a, x-y)
            elif op.startswith('cmov'):
                if self.flags[op[4:]]:
                    write(a, read(args[1]))
            elif op.startswith('set'):
                write(a, int(self.flags[op[3:]]))
            elif op in ('mul', 'div'):
                bits = a[1]
                require(bits == 64 or (op == 'div' and bits == 32), 'wide arithmetic')
                if op == 'mul':
                    r['rdx'], r['rax'] = divmod(r['rax'] * read(a), 1 << 64)
                else:
                    mask = (1 << bits) - 1
                    dividend = ((r['rdx'] & mask) << bits) | (r['rax'] & mask)
                    divisor = read(a)
                    require(divisor != 0, 'zero divisor')
                    r['rax'], r['rdx'] = divmod(dividend, divisor)
                    require(r['rax'] <= mask, 'division range')
                self.flags = {}
            else:
                x = read(a)
                y = read(args[1]) if len(args) > 1 else 1
                if op == 'imul':
                    value = y * read(args[2]) if len(args) == 3 else x*y
                elif op == 'sbb':
                    value = x-y-int(self.flags['b'])
                elif op in ('inc', 'add'):
                    value = x+y
                elif op == 'dec':
                    value = x-1
                elif op == 'and':
                    value = x & y
                elif op == 'xor':
                    value = x ^ y
                elif op in ('shl', 'shr'):
                    count = y & (63 if a[1] == 64 else 31)
                    value = x << count if op == 'shl' else x >> count
                else:
                    raise ValueError('unsupported fixture operation ' + op)
                write(a, value)
                self.flags = {'ne': read(a) != 0, 'e': read(a) == 0} if op == 'add' else {}
            pc = end
        return pc
