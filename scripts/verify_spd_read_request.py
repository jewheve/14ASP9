#!/usr/bin/env python3
"""Compare the PlatformSpdReadPei request callback and two reader slots offline."""
import argparse
import ctypes as c
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import uuid

from test_spd_read import CPU, Mock
from verify_pmf7 import pinned
from verify_spd_cache import PRODUCER, SPD
from verify_spd_cache_read import (
    BASE as READER_BASE, BUF, ENTRY_SIZE, ERROR, GUID, PAGE_FN, PEI, READ_FN,
    ROOT, SAVED_REGISTERS, SERVICES, STACK, STOP, CacheCPU, Fixture,
    Services as CacheServices, call_c, code_ranges, need, sha,
)

BASE = 0x09b8a640
ENTRY = 0x28a
RANGES = ((ENTRY, 0x3b1), (0x5aa, 0x601), (0x6cf, 0x6fc))
COUNT = BASE + 0x578
READER_RANGES = ((0x4c9, 0x572),)
PPI_GUID = uuid.UUID("d18338dc-65e8-4819-a6f7-6e71cf03861a").bytes_le
STAGE1 = "355ec9a0efe05f9cc1a4b8d44d69ffff42634de3902bd2118e39e392dbad4cf6"
SAVER = "3e98c6d3a50a804ebe85e6af05ecb0c5f672f3d8325037cb2620e638146ce571"
IDT, REQUEST, HOB, PPI = 0x2050, 0x2600, 0x2800, 0x3500
HOBS, LOCATE, CACHE_READ, DEVICE_READ = (0x2300, 0x2304, 0x2308, 0x230c)
OUTPUT = slice(BUF - 8, BUF + ENTRY_SIZE + 8)

HOBS_FN = c.CFUNCTYPE(c.c_void_p, c.c_void_p)
COUNT_FN = c.CFUNCTYPE(c.c_uint8, c.c_void_p)
LOCATE_FN = c.CFUNCTYPE(c.c_uint32, c.c_void_p)
CACHE_READ_FN = c.CFUNCTYPE(c.c_uint8, c.c_void_p, c.c_uint8, c.c_uint8,
                            c.c_uint8, c.POINTER(c.c_uint8))
DEVICE_READ_FN = c.CFUNCTYPE(c.c_uint32, c.c_void_p, c.c_uint8, c.POINTER(c.c_uint8))


class Services(c.Structure):
    _fields_ = [("hob_list", HOBS_FN), ("get_count", COUNT_FN),
                ("locate_reader", LOCATE_FN), ("read_cache", CACHE_READ_FN),
                ("read_device", DEVICE_READ_FN)]


def make_hobs(rows, noise, prefix_count):
    def hob(kind, data):
        data += bytes(-len(data) % 8)
        return struct.pack("<HHI", kind, len(data) + 8, 0) + data

    hobs = hob(1, bytes(48))
    for i in range(noise):
        other = bytearray(GUID)
        other[i * 4] ^= 1
        hobs += hob(4, other) + hob(3, bytes(16))
    if rows is not None:
        # Real no-match/zero-count cases may write the terminating record.
        hobs += hob(4, GUID + bytes(prefix_count) + rows + bytes([0x76]) * 5)
    return hobs + hob(0xffff, b"")


class RequestFixture:
    def __init__(self, case):
        rows, noise, counts, status, first, second = case
        self.hobs = make_hobs(rows, noise, counts[0] if counts else 0)
        self.counts = iter(counts)
        self.status = status
        self.first = first
        self.second = second
        self.trace = []

    def hob_list(self):
        self.trace.append(("hobs",))
        return self.hobs

    def count(self):
        value = next(self.counts)
        self.trace.append(("count", value))
        return value

    def locate(self):
        self.trace.append(("locate", self.status))
        return self.status

    def first_result(self, args):
        self.trace.append(("first", *args, self.first))
        data = bytes([0xc7]) * ENTRY_SIZE if self.first & 0xff else b""
        return self.first, data

    def second_result(self, address):
        self.trace.append(("second", address, self.second))
        return self.second, bytes([0xd8]) * 17


class RequestCPU(CacheCPU):
    """Run the pinned callback and helper instructions with synthetic PEI services."""

    def __init__(self, code, image, keys, fixture):
        CPU.__init__(self, code, 0, fixture)
        self.pc = BASE + ENTRY
        self.image = image
        self.visited = set()
        self.r.update(SAVED_REGISTERS)
        for i, value in enumerate((STOP, PEI, 0x3540, REQUEST)):
            self.store(STACK + i * 4, value, 4)
        self.store(PEI, SERVICES, 4)
        self.store(IDT - 4, PEI, 4)
        self.store(SERVICES + 0x30, HOBS, 4)
        self.store(SERVICES + 0x20, LOCATE, 4)
        self.store(PPI, CACHE_READ, 4)
        self.store(PPI + 4, DEVICE_READ, 4)
        for i, key in enumerate(keys):
            self.store(REQUEST + 0x29 + i, key, 1)
        self.store(REQUEST + 0x2c, BUF, 4)

    def read(self, operand):
        if operand.startswith("ds:"):
            return self.load(int(operand[3:], 0), 4)
        return super().read(operand)

    def load(self, address, size):
        if BASE <= address <= BASE + len(self.image) - size:
            start = address - BASE
            return int.from_bytes(self.image[start:start + size], "little")
        return CPU.load(self, address, size)

    def call(self, target):
        stack = self.r["esp"]
        if target == COUNT:
            self.write("al", self.mock.count())
        elif target == HOBS:
            need(self.load(stack, 4) == PEI, "wrong GetHobList services pointer")
            hobs = self.mock.hob_list()
            self.mem[HOB:HOB + len(hobs)] = hobs
            self.store(self.load(stack + 4, 4), HOB, 4)
            # The wrapper takes the output pointer even when the status has bit 31 set.
            self.r["eax"] = ERROR
        elif target == LOCATE:
            args = tuple(self.load(stack + i * 4, 4) for i in range(5))
            need(args[:4] == (PEI, BASE + 0x730, 0, 0), "wrong LocatePpi arguments")
            status = self.mock.locate()
            if not status & 0x80000000:
                self.store(args[4], PPI, 4)
            self.r["eax"] = status
        elif target == CACHE_READ:
            args = tuple(self.load(stack + i * 4, 4) for i in range(5))
            need(args[0] == PEI and args[4] == BUF, "wrong first slot pointers")
            status, data = self.mock.first_result(tuple(x & 0xff for x in args[1:4]))
            self.mem[BUF:BUF + len(data)] = data
            self.r["eax"] = status
        elif target == DEVICE_READ:
            args = tuple(self.load(stack + i * 4, 4) for i in range(3))
            need(args[0] == PEI and args[2] == BUF, "wrong second slot pointers")
            status, data = self.mock.second_result(args[1] & 0xff)
            self.mem[BUF:BUF + len(data)] = data
            self.r["eax"] = status
        else:
            self.push(self.pc)
            self.pc = target

    def step(self):
        end, op, args = self.code[self.pc]
        if op not in ("sidtd", "leave", "setne", "imul"):
            return super().step()
        self.visited.add(self.pc)
        self.pc = end
        if op == "sidtd":
            addr = self.addr(args[0])
            self.store(addr, 0x7ff, 2)
            self.store(addr + 2, IDT, 4)
        elif op == "leave":
            self.r["esp"] = self.r["ebp"]
            self.r["ebp"] = self.pop()
        elif op == "setne":
            self.write(args[0], int(not self.z))
        else:
            self.write(args[0], self.read(args[1]) * self.read(args[2]))
            # IMUL flags are unused before the return from this region.

    def run(self):
        for _ in range(12000):
            if self.pc == STOP:
                need(self.r["esp"] == STACK + 4, "notification did not restore stack")
                need(all(self.r[k] == v for k, v in SAVED_REGISTERS.items()),
                     "notification clobbered callee-saved registers")
                hobs = bytes(self.mem[HOB:HOB + len(self.mock.hobs)])
                return self.r["eax"], hobs, bytes(self.mem[OUTPUT])
            self.step()
        raise ValueError("notification instruction budget exhausted")


def call_model(fn, keys, fixture):
    hobs = c.create_string_buffer(fixture.hobs)
    buf = (c.c_uint8 * (ENTRY_SIZE + 16))(*([0xa5] * (ENTRY_SIZE + 16)))

    @HOBS_FN
    def get_hobs(_):
        fixture.hob_list()
        return c.addressof(hobs)

    @COUNT_FN
    def count(_):
        return fixture.count()

    @LOCATE_FN
    def locate(_):
        return fixture.locate()

    @CACHE_READ_FN
    def first(_, address, key_a, key_b, out):
        status, data = fixture.first_result((address, key_a, key_b))
        if data:
            c.memmove(out, data, len(data))
        return status

    @DEVICE_READ_FN
    def second(_, address, out):
        status, data = fixture.second_result(address)
        c.memmove(out, data, len(data))
        return status

    services = Services(get_hobs, count, locate, first, second)
    output = c.cast(c.byref(buf, 8), c.POINTER(c.c_uint8))
    result = fn(c.byref(services), None, *keys, output)
    return result, hobs.raw[:-1], bytes(buf)


class ComposedFixture(RequestFixture):
    """Use both separately recovered slots, sharing the notification's synthetic HOB."""

    def __init__(self, case, readers, library):
        rows, noise, keys, cfg = case
        super().__init__((rows, noise, (4,) * 7, 3, 0, 0))
        self.cache_image, self.cache_code, self.device_code = readers
        self.cache_type, self.cache_fault, self.device_type, self.device_fault = cfg
        self.library = library
        self.entry = next(i for i in range(4) if tuple(rows[i * 5 + 1:i * 5 + 3]) == keys)

    def first_result(self, args):
        fixture = Fixture(b"", (4,) * 7, self.cache_type, self.cache_fault, False, self.entry)
        fixture.hobs = self.hobs
        if self.library:
            status, buf = call_c(self.library.spd_cache_read_model, args, fixture)
        else:
            status, buf = CacheCPU(self.cache_code, self.cache_image, args, fixture, 0).run()
        self.trace.append(("first", *args, status, fixture.trace))
        return status, buf[8:-8]

    def second_result(self, address):
        fixture = Mock(address, self.device_type, *self.device_fault)
        if self.library:
            buf = (c.c_uint8 * (ENTRY_SIZE + 16))(*([0xa5] * (ENTRY_SIZE + 16)))

            @READ_FN
            def read(_, packed, status):
                value, status[0] = fixture.read(packed)
                return value

            @PAGE_FN
            def page(_, packed, status):
                status[0] = fixture.page(packed)

            out = c.cast(c.byref(buf, 8), c.POINTER(c.c_uint8))
            status = self.library.spd_read_model(address, out, None, read, page)
            buf = bytes(buf)
        else:
            status, buf = CPU(self.device_code, address, fixture).run()
        self.trace.append(("second", address, status, fixture.trace))
        return status, buf[8:-8]


def matrix(rows):
    stable = (4,) * 7
    for keys, (hob_rows, counts), noise, locate, first, second in product(
            ((0, 0), (0, 1), (1, 0), (1, 1), (2, 255), (1, 254)),
            ((rows, stable), (rows, (4, 4, 1, 1)), (rows, (4, 0)), (b"", (0, 0)),
             (rows[:5] * 4, stable), (None, ())),
            (0, 4), (0, 3, 0x80000014), (0x12340000, 0x80000001, 0xff),
            (0, 7, ERROR)):
        yield keys, (hob_rows, noise, counts, locate, first, second)


def run_checks(code, image, readers, rows):
    builds = {}
    visited = set()
    with tempfile.TemporaryDirectory(prefix="spd-read-request-") as directory:
        for build, flags in (("O2", ["-O2"]), ("UBSan", ["-O0", "-fsanitize=undefined",
                                                       "-fno-sanitize-recover=all"])):
            path = Path(directory) / f"{build}.so"
            sources = ("models/spd_read_request.c", "models/spd_cache_read.c",
                       "recovered/spd_read_model.c", "recovered/pei_helpers.c")
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                            "-I", ROOT / "include", *flags, *(ROOT / p for p in sources),
                            "-o", path], check=True, timeout=30)
            library = c.CDLL(str(path))
            fn = library.spd_read_request_model
            fn.argtypes = [c.POINTER(Services), c.c_void_p, c.c_uint8, c.c_uint8,
                           c.POINTER(c.c_uint8)]
            fn.restype = c.c_uint32
            library.spd_cache_read_model.argtypes = [c.POINTER(CacheServices), c.c_void_p,
                                                     c.c_uint8, c.c_uint8, c.c_uint8,
                                                     c.POINTER(c.c_uint8)]
            library.spd_cache_read_model.restype = c.c_bool
            library.spd_read_model.argtypes = [c.c_uint8, c.POINTER(c.c_uint8), c.c_void_p,
                                               READ_FN, PAGE_FN]
            library.spd_read_model.restype = c.c_uint32

            def check(keys, orig, model):
                cpu = RequestCPU(code, image, keys, orig)
                expected = cpu.run()
                actual = call_model(fn, keys, model)
                need(actual == expected and orig.trace == model.trace,
                     f"notification mismatch for {keys!r}: status {actual[0]:#x}/{expected[0]:#x}; "
                     f"trace heads {model.trace[:6]!r}/{orig.trace[:6]!r}")
                visited.update(cpu.visited)

            cases = composed = 0
            for keys, case in matrix(rows):
                check(keys, RequestFixture(case), RequestFixture(case))
                cases += 1
            for keys, (typ, fault), (dev_type, dev_fault) in product(
                    ((0, 0), (0, 1), (1, 0), (1, 1)),
                    ((8, (None, 0, 0)), (12, (None, 0, 0)), (12, (3, 1, 0)),
                     (11, (0, 0, ERROR))),
                    ((0x0b, (None, None, False, False)), (0x0c, (2, 17, False, True)),
                     (0x0b, (0, None, True, False)))):
                case = (rows, 4, keys, (typ, fault, dev_type, dev_fault))
                check(keys, ComposedFixture(case, readers, None),
                      ComposedFixture(case, readers, library))
                composed += 1
            builds[build] = {"cases": cases, "composed_reader_cases": composed}
    return builds, visited


def check_hob_references(pe):
    early = pinned(pe / f"{STAGE1}.efi", STAGE1)
    saver = pinned(pe / f"{SAVER}.efi", SAVER)
    need(early[0x34b0:0x34c0] == saver[0x3230:0x3240] == GUID,
         "additional SPD HOB GUID references differ")
    early_ref = 0x586
    size, guid_addr, disp = struct.unpack_from("<xBxIxi", early, early_ref)
    need(size == 4 and guid_addr == 0x09b1b560 + 0x34b0 and early_ref + 12 + disp == 0x23c6,
         "PlatformStage1Pei HOB build arguments differ")
    saver_guid_rva = 0x19ad + 7 + struct.unpack_from("<i", saver, 0xdb0)[0]
    need(saver_guid_rva == 0x4030 and saver[0xdc1:0xdcd] ==
         bytes.fromhex("48 8d 58 18 48 89 5d c7 48 8d 3c 33") and
         saver[0xea1:0xea4] == bytes.fromhex("80 3f 00") and
         saver[0x12c0:0x12c5] == bytes.fromhex("48 83 45 ff 05"),
         "SaveSpdToRomDxe HOB prefix or record traversal differs")
    return {"platform_stage1_sha256": STAGE1, "platform_stage1_payload_bytes": size,
            "save_spd_sha256": SAVER, "save_spd_record_flag_check_rva": 0x1aa1}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    args = parser.parse_args()
    pe = args.inventory / "local-only/pe"
    producer = pe / f"{PRODUCER}.efi"
    consumer = pe / f"{SPD}.efi"
    image, reader_image = pinned(producer, PRODUCER), pinned(consumer, SPD)
    need(image[0x700:0x710] == GUID and image[0x730:0x740] == PPI_GUID,
         "producer GUIDs differ")
    need(image[0x501:0x504] == bytes.fromhex("c7 46 10") and
         int.from_bytes(image[0x504:0x508], "little") == BASE + ENTRY,
         "PPI interface callback pointer differs")
    references = check_hob_references(pe)
    code = code_ranges(producer, image, BASE, RANGES)
    cache = code_ranges(consumer, reader_image)
    device = code_ranges(consumer, reader_image, READER_BASE, READER_RANGES)
    # The earlier restricted interpreter consumes decimal relative targets.
    device = {pc: (end, op, (str(int(ops[0], 0)),)
                   if op in ("call", "jl", "js", "jne", "jb", "jmp") else ops)
              for pc, (end, op, ops) in device.items()}
    builds, visited = run_checks(code, image, (reader_image, cache, device), image[0x750:0x764])
    count = sum(BASE + ENTRY <= pc < BASE + 0x3b1 for pc in visited)
    print(json.dumps({"producer_sha256": PRODUCER, "reader_sha256": SPD,
                      "ranges": [[a, z, sha(image[a:z])] for a, z in RANGES],
                      "callback_instructions": sum(BASE + ENTRY <= pc < BASE + 0x3b1 for pc in code),
                      "callback_instruction_starts_visited": count,
                      "interpreted_instruction_starts_visited": len(visited),
                      "builds": builds,
                      "hob_references": references,
                      "scope": "original callback and both reader slots under synthetic HOB/PCD/PEI and device services; EFI status, HOB, buffer and service trace"},
                     indent=2))


if __name__ == "__main__":
    main()
