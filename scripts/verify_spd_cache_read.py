#!/usr/bin/env python3
"""Compare the original SPD cache reader and host C with offline service fixtures."""

import argparse
import ctypes as c
from itertools import product
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile
import uuid

from test_spd_read import BASE, BUF, STACK, STOP, CPU, sha
from verify_pmf7 import pinned
from verify_spd_cache import SPD, PRODUCER

ROOT = Path(__file__).resolve().parents[1]
ENTRY = 0x282
RANGES = ((0x220, 0x259), (ENTRY, 0x4c9), (0x58c, 0x5d4))
PCD, COPY, READ, PAGE = (BASE + rva for rva in (0x572, 0x58c, 0x626, 0x642))
PCD_PPI, SERVICES, PEI, HOB = 0x2000, 0x2100, 0x2200, 0x2400
HOB_CALL, COUNT_CALL = 0x2300, 0x2304
CACHE_BASE, ENTRY_SIZE = 0xffd7b000, 512
GUID = uuid.UUID("d9a0b452-f7f7-4eba-8a0f-4410442d3b63").bytes_le
ERROR = 0x80000007
REGISTERS = {reg: (f"e{pair}", width, shift) for pair, low, high in (
    ("ax", "al", "ah"), ("bx", "bl", "bh"), ("cx", "cl", "ch"), ("dx", "dl", "dh"),
) for reg, width, shift in ((pair, 16, 0), (low, 8, 0), (high, 8, 8))}
REGISTERS.update(si=("esi", 16, 0), di=("edi", 16, 0))
BRANCHES = {"je", "jne", "ja", "jae", "jb", "jbe", "jl", "jge", "jmp"}
SAVED_REGISTERS = dict(ebx=0x11223344, esi=0x22334455, edi=0x33445566, ebp=0x44556677)


def need(condition, message):
    if not condition:
        raise ValueError(message)


def code_ranges(path, image):
    instructions = {}
    for start, stop in RANGES:
        result = subprocess.run(["objdump", "-d", "-Mintel", "--insn-width=16",
                                 f"--start-address={BASE + start}",
                                 f"--stop-address={BASE + stop}", str(path)],
                                capture_output=True, text=True, check=True, timeout=15)
        pc = BASE + start
        for line in result.stdout.splitlines():
            row = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)(\S.*)$", line)
            if row is None:
                continue
            raw = bytes.fromhex(row[2])
            need(int(row[1], 16) == pc and image[pc - BASE:pc - BASE + len(raw)] == raw,
                 "noncontiguous disassembly or instruction bytes changed")
            op, _, operands = row[3].strip().lower().partition(" ")
            end = pc + len(raw)
            args = tuple(operands.strip().split(",")) if operands else ()
            if op in BRANCHES or (op == "call" and args[0].startswith("0x")):
                width = 1 if len(raw) == 2 else 4
                target = end + int.from_bytes(raw[-width:], "little", signed=True)
                need(target == int(args[0], 0), "relative target disagrees with instruction bytes")
            instructions[pc] = (end, op, args)
            pc = end
        need(pc == BASE + stop, "incomplete disassembly")
    return instructions


def hob_list(rows):
    def header(kind, length):
        return struct.pack("<HHI", kind, length, 0)

    data = header(1, 56) + bytes(48) + header(4, 24) + bytes(16)
    if rows is not None:
        payload = bytes(len(rows) // 5) + rows
        payload += bytes(-len(payload) % 8)
        data += header(4, 24 + len(payload)) + GUID + payload
    return data + header(0xffff, 8)


class Fixture:
    def __init__(self, rows, counts, typ, read_fault, page_error, entry):
        self.hobs = hob_list(rows)
        self.counts = iter(counts)
        self.type = typ
        self.fault = read_fault
        self.page_error = page_error
        self.entry = entry
        self.trace = []
        self.selected_page = 0
        self.reads = 0

    def get_hobs(self):
        self.trace.append(("hobs",))
        return self.hobs

    def count(self):
        value = next(self.counts)
        self.trace.append(("count", value))
        return value

    def read(self, packed):
        position = (packed >> 8) + self.selected_page * ENTRY_SIZE // 2
        value = (self.type if self.reads == 0 else
                 CACHE[self.entry * ENTRY_SIZE + position])
        fault_at, bad_byte, status = self.fault
        if self.reads == fault_at:
            value ^= bad_byte
        else:
            status = 3
        self.reads += 1
        self.trace.append(("read", packed, value, status))
        return value, status

    def page(self, packed):
        self.selected_page = {0x6e: 1, 0x6c: 0}[packed]
        status = ERROR if self.page_error else 0
        self.trace.append(("page", packed, status))
        return status

    def cache(self, address, size):
        off = address - CACHE_BASE
        need(0 <= off <= len(CACHE) - size, "external cache read")
        self.trace.append(("cache", address, size))
        return CACHE[off:off + size]


class CacheCPU(CPU):
    """Only the pinned method and its ordinary-memory helpers enter this interpreter."""

    def __init__(self, code, image, args, fixture, hob_status):
        super().__init__(code, args[0], fixture)
        self.pc = BASE + ENTRY
        self.image = image
        self.hob_status = hob_status
        self.df = False
        self.visited = set()
        self.copying = False
        self.r.update(SAVED_REGISTERS)
        for n, value in enumerate((STOP, PEI, *args, BUF)):
            self.store(STACK + 4 * n, value, 4)
        self.store(PEI, SERVICES, 4)
        self.store(SERVICES + 0x30, HOB_CALL, 4)
        self.store(PCD_PPI + 4, COUNT_CALL, 4)

    def addr(self, operand):
        expr = operand.split("[", 1)[-1].rstrip("]").split(":")[-1]
        result = 0
        for term in expr.replace("-", "+-").split("+"):
            name, _, scale = term.partition("*")
            result += self.r[name] * int(scale or "1", 0) if name in self.r else int(name, 0)
        return result & 0xffffffff

    def width(self, operand):
        if operand in REGISTERS:
            return REGISTERS[operand][1]
        return {"byte": 8, "word": 16}.get(operand.split()[0], 32)

    def read(self, operand):
        if operand in REGISTERS:
            name, width, shift = REGISTERS[operand]
            return (self.r[name] >> shift) & ((1 << width) - 1)
        if operand.startswith(("byte ptr", "word ptr", "dword ptr")):
            return self.load(self.addr(operand), self.width(operand) // 8)
        return super().read(operand)

    def write(self, operand, value):
        if operand in REGISTERS:
            name, width, shift = REGISTERS[operand]
            mask = ((1 << width) - 1) << shift
            self.r[name] = (self.r[name] & ~mask) | ((value << shift) & mask)
        else:
            super().write(operand, value)

    def load(self, address, size):
        if BASE <= address <= BASE + len(self.image) - size:
            off = address - BASE
            data = self.image[off:off + size]
        elif CACHE_BASE <= address <= CACHE_BASE + len(CACHE) - size:
            off = address - CACHE_BASE
            data = CACHE[off:off + size] if self.copying else self.mock.cache(address, size)
        else:
            return super().load(address, size)
        return int.from_bytes(data, "little")

    def call(self, target):
        stack = self.r["esp"]
        if target == HOB_CALL:
            need(self.load(stack, 4) == PEI, "wrong GetHobList parameter")
            hobs = self.mock.get_hobs()
            self.mem[HOB:HOB + len(hobs)] = hobs
            self.store(self.load(stack + 4, 4), HOB, 4)
            self.r["eax"] = self.hob_status
        elif target == PCD:
            self.r["eax"] = PCD_PPI
        elif target == COUNT_CALL:
            need((self.load(stack, 4), self.load(stack + 4, 4)) ==
                 (BASE + 0x710, 0x90000001), "wrong PCD namespace/token")
            self.write("al", self.mock.count())
        elif target == READ:
            value, status = self.mock.read(self.r["ecx"])
            self.write("al", value)
            self.store(self.r["edx"], status, 4)
        elif target == PAGE:
            self.store(self.load(stack, 4), self.mock.page(self.r["ecx"]), 4)
            self.write("al", 0)
        else:
            if target == COPY:
                self.mock.cache(self.r["edx"], ENTRY_SIZE)
                self.copying = True
            self.push(self.pc)
            self.pc = target

    def run(self):
        for _ in range(12000):
            if self.pc == STOP:
                need(self.r["esp"] == STACK + 4, "original did not restore its stack")
                need(all(self.r[name] == value for name, value in SAVED_REGISTERS.items()),
                     "original did not preserve its callee-saved registers")
                return self.read("al"), bytes(self.mem[BUF - 8:BUF + ENTRY_SIZE + 8])
            self.visited.add(self.pc)
            self.pc, op, args = self.code[self.pc]
            x, y = (*args, "", "")[:2]
            if op == "push":
                self.push(self.read(x))
            elif op == "pop":
                self.write(x, self.pop())
            elif op in ("mov", "movzx"):
                self.write(x, self.read(y))
            elif op == "lea":
                self.write(x, self.addr(y))
            elif op in ("and", "or", "xor", "add", "sub", "shl", "shr", "inc"):
                self.arithmetic(op, x, y)
            elif op == "cmp":
                self.cmp(self.read(x), self.read(y), self.width(x))
            elif op == "test":
                self.cmp(self.read(x) & self.read(y), 0, self.width(x))
            elif op in BRANCHES:
                take = {"je": self.z, "jne": not self.z, "ja": not (self.c or self.z),
                        "jae": not self.c, "jb": self.c, "jbe": self.c or self.z,
                        "jl": self.s != self.o, "jge": self.s == self.o, "jmp": True}
                if take[op]:
                    self.pc = int(x, 0)
            elif op == "call":
                self.call(self.read(x))
            elif op == "ret":
                self.pc = self.pop()
            elif op in ("cld", "std"):
                self.df = op == "std"
            elif op == "rep" and x.startswith("movs "):
                self.move_string(4 if "dword" in x else 1)
            else:
                raise ValueError(f"unsupported operation {op} {args}")
        raise ValueError("instruction budget exhausted")

    def arithmetic(self, op, x, y):
        a, b, width = self.read(x), self.read(y) if y else 1, self.width(x)
        if op == "sub":
            self.cmp(a, b, width)
            value = a - b
        elif op in ("add", "inc"):
            value = a + b
            sign = 1 << (width - 1)
            self.z = value % (2 * sign) == 0
            self.s = bool(value & sign)
            self.o = bool(~(a ^ b) & (a ^ value) & sign)
            if op == "add":
                self.c = value >= 2 * sign
        else:
            value = {"and": lambda: a & b, "or": lambda: a | b, "xor": lambda: a ^ b,
                     "shl": lambda: a << b, "shr": lambda: a >> b}[op]()
            self.cmp(value, 0, width)  # Shift carry/overflow are dead in the pinned ranges.
        self.write(x, value)

    def move_string(self, size):
        count = self.r["ecx"]
        need(count * size <= ENTRY_SIZE, "unexpected string copy length")
        step = -size if self.df else size
        for _ in range(count):
            self.store(self.r["edi"], self.load(self.r["esi"], size), size)
            self.r["esi"] += step
            self.r["edi"] += step
        self.r["ecx"] = 0


HOBS_FN = c.CFUNCTYPE(c.c_void_p, c.c_void_p)
COUNT_FN = c.CFUNCTYPE(c.c_uint8, c.c_void_p)
READ_FN = c.CFUNCTYPE(c.c_uint8, c.c_void_p, c.c_uint32, c.POINTER(c.c_uint32))
PAGE_FN = c.CFUNCTYPE(None, c.c_void_p, c.c_uint32, c.POINTER(c.c_uint32))
CACHE_FN = c.CFUNCTYPE(c.c_void_p, c.c_void_p, c.c_uint32, c.c_size_t)
CACHE = bytes((entry * 19 + offset * 37 + offset // 256) % 256
              for entry in range(8) for offset in range(ENTRY_SIZE))
CACHE_BUFFER = c.create_string_buffer(CACHE)


class Services(c.Structure):
    _fields_ = [("hob_list", HOBS_FN), ("get_count", COUNT_FN), ("read", READ_FN),
                ("page", PAGE_FN), ("cache", CACHE_FN)]


def call_c(fn, args, fixture):
    hobs = c.create_string_buffer(fixture.hobs)
    buf = (c.c_uint8 * (ENTRY_SIZE + 16))(*([0xa5] * (ENTRY_SIZE + 16)))

    @HOBS_FN
    def get_hobs(_):
        fixture.get_hobs()
        return c.addressof(hobs)

    @COUNT_FN
    def count(_):
        return fixture.count()

    @READ_FN
    def read(_, packed, status):
        value, status[0] = fixture.read(packed)
        return value

    @PAGE_FN
    def page(_, packed, status):
        status[0] = fixture.page(packed)

    @CACHE_FN
    def cache(_, address, size):
        fixture.cache(address, size)
        return c.addressof(CACHE_BUFFER) + address - CACHE_BASE

    services = Services(get_hobs, count, read, page, cache)
    output = c.cast(c.byref(buf, 8), c.POINTER(c.c_uint8))
    return fn(c.byref(services), None, *args, output), bytes(buf)


def scenarios(rows):
    keys = [(rows[i + 1], rows[i + 2]) for i in range(0, len(rows), 5)]
    miss = next(key for key in product(range(256), repeat=2) if key not in keys)
    stable = (4,) * 7
    locations = [(rows, stable, key, keys.index(key)) for key in keys]
    locations += [(rows, stable, miss, 4), (b"", (0, 0), miss, 0),
                  (rows[:5] * 4, stable, keys[0], 0),
                  (rows, (4, 4, 2, 2), miss, 2), (None, (), miss, 0)]
    faults = [(None, 0, 0), (0, 0, ERROR), (1, 1, 0), (1, 0, ERROR),
              (3, 0, ERROR), (9, 1, 0), (10, 0, ERROR), (18, 0, ERROR)]
    for location, address, typ, fault, page_error in product(
            locations, (0x51, 0xd3), (0, 7, 8, 9, 10, 11, 12, 13, 255), faults, (False, True)):
        hobs, counts, key, entry = location
        yield (address, *key), (hobs, counts, typ, fault, page_error, entry), 0
    # The original consumes the list supplied by the service even with this status.
    yield (0x51, *keys[0]), (rows, stable, 11, (None, 0, 0), False, 0), ERROR


def check_models(code, image, rows):
    results, visited = {}, set()
    with tempfile.TemporaryDirectory(prefix="spd-cache-read-") as directory:
        for build, flags in (("O2", ["-O2"]), ("UBSan", ["-O0", "-fsanitize=undefined",
                                                       "-fno-sanitize-recover=all"])):
            library = Path(directory) / f"{build}.so"
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                            "-I", str(ROOT / "include"), *flags, ROOT / "models/spd_cache_read.c",
                            "-o", library], check=True, timeout=30)
            fn = c.CDLL(str(library)).spd_cache_read_model
            fn.argtypes = [c.POINTER(Services), c.c_void_p, c.c_uint8, c.c_uint8, c.c_uint8,
                           c.POINTER(c.c_uint8)]
            fn.restype = c.c_bool
            result = {"cases": 0, "accepted": 0, "rejected": 0, "events": 0}
            for args, data, hob_status in scenarios(rows):
                original, reconstructed = Fixture(*data), Fixture(*data)
                cpu = CacheCPU(code, image, args, original, hob_status)
                expected = cpu.run()
                actual = call_c(fn, args, reconstructed)
                need(actual == expected and original.trace == reconstructed.trace,
                     f"differential mismatch {args}, type={data[2]}, read fault={data[3]}")
                visited.update(cpu.visited)
                result["cases"] += 1
                result["accepted" if actual[0] else "rejected"] += 1
                result["events"] += len(original.trace)
            results[build] = result
    return results, visited


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    args = parser.parse_args()
    pe = args.inventory / "local-only/pe"
    path = pe / f"{SPD}.efi"
    consumer = pinned(path, SPD)
    producer = pinned(pe / f"{PRODUCER}.efi", PRODUCER)
    need(consumer[0x6f0:0x700] == producer[0x700:0x710] == GUID, "SPD HOB GUID changed")
    ppi_guid = uuid.UUID("d18338dc-65e8-4819-a6f7-6e71cf03861a").bytes_le
    need(consumer[0x720:0x730] == producer[0x730:0x740] == ppi_guid, "SPD cache PPI GUID changed")
    need(struct.unpack_from("<5I", consumer, 0x730) ==
         (0x80000010, BASE + 0x720, BASE + 0x73c, BASE + ENTRY, BASE + 0x4c9),
         "unexpected provider descriptor or interface slots")
    need(producer[0x35a:0x363] == bytes.fromhex("68 70 ad b8 09 56 ff 50 20") and
         producer[0x37c:0x385] == bytes.fromhex("ff 10 83 c4 14 84 c0 74 04") and
         producer[0x393:0x396] == bytes.fromhex("ff 50 04"),
         "unexpected producer provider lookup, cache call or fallback")
    code = code_ranges(path, consumer)
    results, visited = check_models(code, consumer, producer[0x750:0x764])
    print(json.dumps({"consumer_sha256": SPD, "producer_sha256": PRODUCER,
                      "ranges": [[a, z, sha(consumer[a:z])] for a, z in RANGES],
                      "method_instructions": sum(BASE + ENTRY <= pc < BASE + 0x4c9 for pc in code),
                      "method_instruction_starts_visited": sum(BASE + ENTRY <= pc < BASE + 0x4c9 for pc in visited),
                      "interpreted_instruction_starts_visited": len(visited), "builds": results,
                      "scope": "AL byte, output buffer and guards, synthetic HOB/PCD/bus/cache trace; no live hardware or PEI dispatch"}, indent=2))


if __name__ == "__main__":
    main()
