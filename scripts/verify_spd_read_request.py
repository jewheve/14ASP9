#!/usr/bin/env python3
"""Compare the PlatformSpdReadPei request callback and two reader slots offline."""
import argparse
import ctypes as c
from itertools import product
import json
import re
from pathlib import Path
import struct
import subprocess
import tempfile
import uuid

from pcd_inventory import amd_stream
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
CPU_MEM = "24d3da6e4def856cdd21d9725fa9e5c53685f4cd4c38382013f5c34524ed190f"
PLATFORM_PPI_GUID = uuid.UUID("5f02b45f-a78e-4462-ba08-c0c907fd6568").bytes_le
STAGE1_PPI_GUID = uuid.UUID("63b6e435-32bc-49c6-81bd-b7a1a0fe1a6c").bytes_le
CPU_MEM_PPI_GUID = uuid.UUID("9a7ef41e-c140-4bd1-b884-1e11240b4ce6").bytes_le
PE_INVENTORY = "e8ff8bb588a9502713d3802ce3b1802d238d890d65becda73ee31f2c02f52546"
DEPEX_INVENTORY = "0c5cd946e22d0496bd1d79eb6e4921bf59ea684468adcf93bbafe651a94e1cee"
MAIN_STREAM = "6f7266ae5c789447fa0b48d1bcaaa8c3e78131abc6483c9e510986b6eee8704a"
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


def full_table_cases(rows):
    cache_reads = ((None, 0, 0), (0, 0, ERROR), (1, 1, 0))
    device_reads = ((None, None, False, False), (0, None, False, True),
                    (None, 0, False, False), (2, 127, True, True))
    for index, typ, status, cache_fault, device_fault, initial in product(
            range(4), (8, 11, 12), (0, 3, 0x8000000e), cache_reads, device_reads, (0, 1)):
        keys = tuple(rows[5 * index + 1:5 * index + 3])
        table = bytearray(rows)
        table[4::5] = bytes([initial]) * 4
        payload = GUID + rows[3::5] + table
        # The matched HOB is exactly the full producer layout. Other entries are ordinary HOBs.
        others = make_hobs(None, 1, 0)
        hobs = others[:-8] + struct.pack("<HHI", 4, 8 + len(payload), 0) + payload + others[-8:]
        yield keys, (rows, 0, keys, (typ, cache_fault, typ, device_fault)), hobs, status
    keys = tuple(rows[1:3])
    yield keys, (rows, 0, keys, (8, cache_reads[0], 8, device_reads[0])), make_hobs(None, 1, 0), 0


def run_checks(code, image, readers, rows, *, full_table=False):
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

            if full_table:
                counts = dict(cases=0, cache_only=0, fallback=0, locate_failed=0, missing_hob=0)
                for keys, case, hobs, status in full_table_cases(rows):
                    orig = ComposedFixture(case, readers, None)
                    model = ComposedFixture(case, readers, library)
                    orig.hobs = model.hobs = hobs
                    orig.status = model.status = status
                    check(keys, orig, model)
                    events = {event[0] for event in orig.trace}
                    if "second" in events:
                        counts["fallback"] += 1
                    elif "first" in events:
                        counts["cache_only"] += 1
                    elif "locate" in events:
                        counts["locate_failed"] += 1
                    else:
                        counts["missing_hob"] += 1
                    counts["cases"] += 1
                builds[build] = counts
                continue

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


def verify_links(inventory, fd, stage1, producer, cpu_mem):
    # Stage1 copies four bytes, then passes that length and the matching GUID to the HOB builder.
    need(stage1[0x56f:0x580] == bytes.fromhex("bf 70 ec b1 09 8b ca 6a 04 2b fa 5b 8a 04 0f 88 01") and
         stage1[0x2397:0x239d] == bytes.fromhex("83 c2 18 6a 04 59"), "Stage1 short HOB changed")
    need(stage1[0x3710:0x3714] == producer[0x750:0x764][3::5], "SPD prefix bytes differ")
    need(stage1[0x3680:0x3690] == STAGE1_PPI_GUID and
         struct.unpack_from("<3I", stage1, 0x3714) == (0x10, 0x09b1ebe0, 0x09b1ec8c) and
         struct.unpack_from("<II", stage1, 0x3734) == (4, 0x09b1ec70), "Stage1 address PPI changed")
    need(producer[0x740:0x750] == PLATFORM_PPI_GUID and
         producer[0x546:0x549] == bytes.fromhex("ff 51 1c") and
         producer[0x69c:0x69f] == bytes.fromhex("ff 52 18"),
         "producer callback descriptor changed")
    # The memory-install PEIM also has a concrete call path through a different Stage1 PPI.
    need(stage1[0x3550:0x3560] == cpu_mem[0xeb0:0xec0] == CPU_MEM_PPI_GUID and
         stage1[0x538:0x541] == bytes.fromhex("68 9c ec b1 09 56 ff 50 18") and
         struct.unpack_from("<3I", stage1, 0x373c) == (0x10, 0x09b1eab0, 0x09b1ecbc) and
         struct.unpack_from("<I", stage1, 0x375c)[0] == 0x09b1bbfc and
         cpu_mem[0x64a:0x654] == bytes.fromhex("b9 f0 bd b8 09 e8 f6 06 00 00") and
         cpu_mem[0x65f:0x661] == bytes.fromhex("ff 10") and
         cpu_mem[0xd6d:0xd70] == bytes.fromhex("ff 52 20"), "memory-install PPI path changed")
    images = json.loads(pinned(inventory / "pe.json", PE_INVENTORY))
    dependencies = json.loads(pinned(inventory / "depex.json", DEPEX_INVENTORY))
    guids = {"spd_hob": GUID, "reader_ppi": PPI_GUID, "platform_callback_ppi": PLATFORM_PPI_GUID,
             "stage1_address_ppi": STAGE1_PPI_GUID}
    pe = inventory / "local-only/pe"
    patterns = {name: re.compile(re.escape(value)) for name, value in guids.items()}
    hits = {name: [] for name in patterns}
    for row in images:
        digest = row["sha256"]
        image = pinned(pe / f"{digest}.efi", digest)
        for name, pattern in patterns.items():
            for match in pattern.finditer(image):
                hits[name].append(dict(module=row["name"], sha256=digest, file_offset=match.start()))
    deps = {name: [row["name"] for row in dependencies if str(uuid.UUID(bytes_le=pattern))
            in row.get("postfix", ())] for name, pattern in guids.items()}
    fd = fd.read_bytes()
    decoded = pinned(inventory.parent / "decoded-main.bin", MAIN_STREAM)
    streams = {label: {name: data.count(value) for name, value in guids.items()}
               for label, data in (("FD", fd), ("decoded-main", decoded), ("amd-pei", amd_stream(fd)))}
    return dict(images_scanned=len(images), depex_records_scanned=len(dependencies),
                literal_references=hits, depex_operands=deps, decoded_stream_literal_counts=streams,
                stage1_memory_install_ppi=str(uuid.UUID(bytes_le=CPU_MEM_PPI_GUID)),
                short_hob_payload_bytes=4,
                full_hob_payload_bytes_at_static_count=24, short_hob_matches_full_address_prefix=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("--full-table-fd", type=Path,
                        help="compare full-table fixtures and verify memory-install links with the pinned FD")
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
    full_table = args.full_table_fd is not None
    if full_table:
        need(reader_image[0x720:0x730] == PPI_GUID and
             struct.unpack_from("<2I", reader_image, 0x73c) == (READER_BASE + 0x282, READER_BASE + 0x4c9),
             "reader PPI or its two slots changed")
        early, cpu_mem = (pinned(pe / f"{h}.efi", h) for h in (STAGE1, CPU_MEM))
        references.update(verify_links(args.inventory, args.full_table_fd, early, image, cpu_mem))
        references["cpu_memory_sha256"] = CPU_MEM
    builds, visited = run_checks(code, image, (reader_image, cache, device), image[0x750:0x764],
                                 full_table=full_table)
    count = sum(BASE + ENTRY <= pc < BASE + 0x3b1 for pc in visited)
    scope = "original callback and both reader slots under synthetic HOB/PCD/PEI and device services; EFI status, HOB, buffer and service trace"
    if full_table:
        scope = "connected reader slots with the full producer table or missing GUID and synthetic services; EFI status, HOB, buffer and service trace"
    print(json.dumps({"producer_sha256": PRODUCER, "reader_sha256": SPD,
                      "ranges": [[a, z, sha(image[a:z])] for a, z in RANGES],
                      "callback_instructions": sum(BASE + ENTRY <= pc < BASE + 0x3b1 for pc in code),
                      "callback_instruction_starts_visited": count,
                      "interpreted_instruction_starts_visited": len(visited),
                      "builds": builds,
                      "hob_references": references,
                      "scope": scope},
                     indent=2))


if __name__ == "__main__":
    main()
