#!/usr/bin/env python3
"""Compare the Stage1 memory reservation PPI and its actual ordinary helpers."""

import argparse
import ctypes as c
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from typing import NamedTuple

from pcd_inventory import amd_stream
from verify_amd_map_builder import WideCPU
from verify_apob_memory_map import check_llvm
from verify_pei_memory_reservation import STAGE1 as IMAGE, STAGE1_BASE as BASE
from verify_pei_memory_reservation import MEMORY_TYPE_GUID, pcd_defaults
from verify_pei_memory_placement import (
    BASE as CONSUMER_BASE, IMAGE as CONSUMER_IMAGE, RANGES as PLACEMENT_RANGES,
    STATIC_PLATFORM_WORD, Fixture as PlacementFixture, PlacementCPU, PlacementInput,
    Result as PlacementResult, call_model as call_placement,
)
from verify_pei_memory_selection import (
    SELECT_RANGES, SelectionCPU, Selection, hob_list, map_payload, MEMORY_MAP_GUID,
)
from verify_pmf7 import pinned
from verify_spd_cache_read import ROOT, STACK, STOP, PEI, SERVICES, SAVED_REGISTERS, code_ranges, need


ENTRY = 0x69c
RANGES = ((0x608, 0x7e3), (0xcc5, 0xd03), (0x15f5, 0x1642),
          (0x220, 0x259), (0x226a, 0x2287), (0x2394, 0x23e8), (0x2456, 0x2472))
VAR_PPI, PCD_PPI = 0x2500, 0x2600
GET_BOOT, GET_VARIABLE, GET_GATE, GET_DEFAULT, GET_SIZE = (0x2700, 0x2704, 0x2708, 0x270c, 0x2710)
OUTPUT, FALLBACK, POOL, HOB = 0x3000, 0x3600, 0x5000, 0x6000


class Fixture(NamedTuple):
    table: bytes
    locate_status: int
    variable_status: int
    boot_mode: int
    boot_status: int
    gate: bool
    max_leaf: int
    features: int
    pool_status: int
    hob_available: bool


class ReservationCPU(WideCPU):
    def __init__(self, code, image, fixture, fallback):
        super().__init__(code, image, (0,), None, 0)
        self.pc = BASE + ENTRY
        self.fixture = fixture
        self.fallback = fallback
        self.store(SERVICES + 0x28, GET_BOOT, 4)
        self.store(VAR_PPI, GET_VARIABLE, 4)
        self.store(PCD_PPI + 0x18, GET_GATE, 4)
        self.store(PCD_PPI + 0x14, GET_DEFAULT, 4)
        self.store(PCD_PPI + 0x1c, GET_SIZE, 4)
        self.mem[FALLBACK:FALLBACK + len(fallback)] = fallback
        self.mem[OUTPUT - 8:OUTPUT + 16] = b"\xa5" * 24
        for i, value in enumerate((STOP, PEI, 0x1234, OUTPUT)):
            self.store(STACK + i * 4, value, 4)
        self.cpuid_queries = []
        self.variable_reads = 0
        self.boot_reads = 0
        self.fallback_calls = []
        self.pool_size = None
        self.payload = None
        self.created = False
        self.contribution = None

    def load(self, address, size):
        if BASE <= address <= BASE + len(self.image) - size:
            return int.from_bytes(self.image[address - BASE:address - BASE + size], "little")
        return super().load(address, size)

    def step(self):
        if self.pc == 0x09b1bc68:
            self.contribution = self.r["eax"]
        end, op, args = self.code[self.pc]
        if op not in ("setne", "shld", "jecxz", "cpuid", "not", "leave"):
            return super().step()
        self.visited.add(self.pc)
        self.pc = end
        if op == "setne":
            self.write(args[0], int(not self.z))
        elif op == "not":
            self.write(args[0], ~self.read(args[0]))
        elif op == "leave":
            self.r["esp"] = self.r["ebp"]
            self.r["ebp"] = self.pop()
        elif op == "jecxz":
            if self.r["ecx"] == 0:
                self.pc = int(args[0], 0)
        elif op == "shld":
            count = self.read(args[2]) & 31
            need(count == 9, "unexpected helper shift count")
            self.write(args[0], (self.read(args[0]) << count) | (self.read(args[1]) >> (32 - count)))
        else:
            # Synthetic CPUID leaves; never execute the processor instruction.
            leaf = self.r["eax"]
            self.cpuid_queries.append(leaf)
            if leaf == 0x80000000:
                self.r.update(eax=self.fixture.max_leaf, ebx=0x12345678, ecx=0, edx=0)
            elif leaf == 0x80000001:
                self.r.update(eax=0, ebx=0, ecx=0, edx=self.fixture.features)
            else:
                raise ValueError("unexpected CPUID leaf")

    def call(self, target):
        stack = self.r["esp"]
        f = self.fixture
        if target == GET_BOOT:
            need(self.load(stack, 4) == PEI, "wrong boot-mode service pointer")
            self.store(self.load(stack + 4, 4), f.boot_mode, 4)
            self.r["eax"] = f.boot_status
            self.boot_reads += 1
        elif target == 0x09b1d9f0:
            guid = self.r["ecx"]
            output = self.load(stack + 4, 4)
            if guid == 0x09b1ea30:
                self.r["eax"] = f.locate_status
                self.store(output, VAR_PPI if f.locate_status == 0 else 0, 4)
            else:
                need(guid == 0x09b1ea20, "unexpected PPI GUID")
                self.store(output, PCD_PPI, 4)
                self.r["eax"] = 0
        elif target == GET_VARIABLE:
            need(tuple(self.load(stack + i * 4, 4) for i in range(4)) ==
                 (VAR_PPI, 0x09b1ede8, 0x09b1ea00, 0), "unexpected variable request")
            size_ptr, buffer = self.load(stack + 16, 4), self.load(stack + 20, 4)
            need(self.load(size_ptr, 4) == 0x88 and 0 < len(f.table) <= 136,
                 "wrong variable-buffer contract")
            self.store(size_ptr, len(f.table), 4)
            self.mem[buffer:buffer + len(f.table)] = f.table
            self.variable_reads += 1
            self.r["eax"] = f.variable_status
        elif target == GET_GATE:
            need((self.load(stack, 4), self.load(stack + 4, 4)) == (0x09b1eb40, 0x1005e),
                 "wrong CPUID gate PCD request")
            self.r["eax"] = int(f.gate)
        elif target in (GET_DEFAULT, GET_SIZE):
            need((self.load(stack, 4), self.load(stack + 4, 4)) == (0x09b1eb60, 0x20000031),
                 "wrong fallback PCD request")
            self.fallback_calls.append(target)
            self.r["eax"] = FALLBACK if target == GET_DEFAULT else len(self.fallback)
        elif target == 0x09b1da3f:
            self.pool_size = self.r["ecx"]
            need(0 < self.pool_size <= 144, "unexpected pool size")
            if f.pool_status == 0:
                self.store(self.r["edx"], POOL, 4)
            self.r["eax"] = f.pool_status
        elif target == 0x09b1d8bc:
            need(self.payload is not None and self.r["ecx"] == 4 and
                 self.r["edx"] == len(self.payload) + 24, "wrong GUID HOB request")
            if f.hob_available:
                length = self.r["edx"]
                self.mem[HOB:HOB + length] = struct.pack("<HHI", 4, length, 0) + b"\xa5" * (length - 8)
                self.r["eax"] = HOB
                self.created = True
            else:
                self.r["eax"] = 0
        else:
            if target == 0x09b1d926:
                need(self.r["ecx"] == 0x09b1ea00, "wrong memory-type HOB GUID")
                length, start = self.load(stack, 4), self.r["edx"]
                need(0 < length <= 144, "wrong HOB payload length")
                self.payload = bytes(self.mem[start:start + length])
            need(target in self.code, "unexpected original helper target")
            self.push(self.pc)
            self.pc = target

    def project(self):
        for _ in range(4000):
            if self.pc == STOP:
                break
            self.step()
        need(self.pc == STOP and self.r["esp"] == STACK + 4, "original stack mismatch")
        need(all(self.r[k] == v for k, v in SAVED_REGISTERS.items()) and not self.df,
             "original saved-register or direction-flag mismatch")
        need(self.boot_reads == 1 and self.variable_reads <= 1 and
             self.fallback_calls in ([], [GET_DEFAULT, GET_SIZE]),
             "unexpected original service order or count")
        need(self.cpuid_queries in ([], [0x80000000], [0x80000000, 0x80000001]),
             "unexpected CPUID query order")
        need(self.mem[OUTPUT - 8:OUTPUT] == b"\xa5" * 8 and
             self.mem[OUTPUT + 8:OUTPUT + 16] == b"\xa5" * 8, "reservation guard changed")
        if self.created:
            expected = struct.pack("<HHI", 4, len(self.payload) + 24, 0) + MEMORY_TYPE_GUID.bytes_le + self.payload
            need(self.mem[HOB:HOB + len(expected)] == expected, "original GUID HOB bytes differ")
        return (self.r["eax"], self.load(OUTPUT, 8), self.contribution, len(self.cpuid_queries),
                bool(self.variable_reads), bool(self.fallback_calls), self.pool_size is not None,
                self.pool_size or 0, self.payload is not None, self.created,
                self.payload or b"")


class Input(c.Structure):
    _fields_ = [("boot_mode", c.c_uint32), ("variable_locate_status", c.c_uint32),
                ("variable_status", c.c_uint32), ("variable_size", c.c_uint32),
                ("cpuid_max_leaf", c.c_uint32), ("cpuid_leaf_features", c.c_uint32),
                ("pool_status", c.c_uint32), ("cpuid_pcd_gate", c.c_bool),
                ("hob_available", c.c_bool)]


class Result(c.Structure):
    _fields_ = [("reservation", c.c_uint64), ("cpuid_contribution", c.c_uint32),
                ("cpuid_queries", c.c_uint32), ("pool_size", c.c_uint32),
                ("payload_size", c.c_uint32), ("variable_read", c.c_bool),
                ("fallback_used", c.c_bool), ("pool_requested", c.c_bool),
                ("hob_requested", c.c_bool), ("hob_created", c.c_bool),
                ("payload", c.c_uint8 * 144)]


def call_model(model, f, fallback):
    inp = Input(f.boot_mode, f.locate_status, f.variable_status, len(f.table),
                f.max_leaf, f.features, f.pool_status, f.gate, f.hob_available)
    out = Result()
    status = model(c.byref(inp), c.create_string_buffer(f.table),
                   c.create_string_buffer(fallback), len(fallback), c.byref(out))
    return (status, out.reservation, out.cpuid_contribution, out.cpuid_queries,
            out.variable_read, out.fallback_used, out.pool_requested, out.pool_size,
            out.hob_requested, out.hob_created, bytes(out.payload[:out.payload_size]))


def fixture_tables(default):
    rows = (
        ((0, 1), (4, 3), (16, 0)),
        ((0, 0), (7, 1), (16, 0)),
        ((17, 1), (16, 0)),
        ((0, 0x80000000), (16, 0)),
        ((16, 0), (4, 3)),
        ((0, 0x100000), (1, 0xfffff), (16, 0)),
        tuple((i % 15, i) for i in range(17)),
    )
    return (default, *(b"".join(struct.pack("<II", *row) for row in table) for table in rows))


def fixtures(default):
    return [Fixture(table, *variable, *boot, *cpuid, pool, hob)
            for table, variable, boot, cpuid, pool, hob in product(
                fixture_tables(default),
                ((0, 0), (0, 1), (0, 0x80000005), (0x8000000e, 0), (1, 0)),
                ((0, 0), (0x20, 0), (0, 0x80000007)),
                ((False, 0x80000001, 0x4000000), (True, 0x80000000, 0),
                 (True, 0x80000001, 0), (True, 0x80000001, 0x4000000)),
                (0, 1, 0x80000009), (False, True))]


def compare(inventory, fd, llvm_library):
    path = inventory / "local-only/pe" / f"{IMAGE}.efi"
    image = pinned(path, IMAGE)
    code = code_ranges(path, image, BASE, RANGES)
    if llvm_library is not None:
        check_llvm(code, image, llvm_library, BASE)
    need(image[0x34a0:0x34b0] == MEMORY_TYPE_GUID.bytes_le and
         image[0x3888:0x38b4] == ("MemoryTypeInformation\0").encode("utf-16-le"),
         "original memory-type identity mismatch")
    database = amd_stream(fd)[0x6c84:0x6c84 + 14944]
    default = pcd_defaults(database)
    start = default["table_offset"]
    fallback = database[start:start + default["table_length"]]
    cases = fixtures(fallback)
    seen = set()
    originals = []
    for f in cases:
        cpu = ReservationCPU(code, image, f, fallback)
        originals.append(cpu.project())
        seen.update(cpu.visited)

    # Feed the original Stage1 HOB and reservation into the original
    # consumer. Compare the equivalent composed compiled C path below.
    consumer_path = inventory / "local-only/pe" / f"{CONSUMER_IMAGE}.efi"
    consumer = pinned(consumer_path, CONSUMER_IMAGE)
    select_code = code_ranges(consumer_path, consumer, CONSUMER_BASE, SELECT_RANGES)
    placement_code = code_ranges(consumer_path, consumer, CONSUMER_BASE, PLACEMENT_RANGES)
    rows = ((0x100000, 0xc0000000, 1), (0x100000000, 0x20000000, 1),
            (0xc1000000, 0x10000000, 2), (0xd2000000, 0x100000, 3))
    map_hobs = hob_list(MEMORY_MAP_GUID, map_payload(rows))
    selection = SelectionCPU(select_code, consumer, map_hobs).project()
    composed = []
    signatures = set()
    for f, actual in zip(cases, originals):
        if actual[0] != 0 or not actual[9] or actual[1] >= 0xb0000000:
            continue
        signature = (actual[1], actual[10], f.boot_mode, f.boot_status)
        if signature in signatures:
            continue
        signatures.add(signature)
        memory_hobs = hob_list(MEMORY_TYPE_GUID, actual[10])
        placement_fixture = PlacementFixture(map_hobs, selection, memory_hobs, actual[1],
                                             STATIC_PLATFORM_WORD, 0, 0, f.boot_status,
                                             f.boot_mode, 0, 0)
        expected = PlacementCPU(placement_code, consumer, placement_fixture).project()
        composed.append((f, placement_fixture, expected))

    digest = hashlib.sha256()
    with tempfile.TemporaryDirectory(prefix="stage1-reserve-") as tmp:
        for optimization in ("-O0", "-O2"):
            library = Path(tmp) / f"reserve-{optimization}.so"
            subprocess.run(["gcc", optimization, "-std=c11", "-Wall", "-Wextra", "-Werror",
                            "-Wconversion", "-pedantic", "-fsanitize=undefined",
                            "-fno-sanitize-recover=all", "-fPIC", "-shared",
                            "-include", str(ROOT / "include/recovered.h"),
                            "-I", str(ROOT / "include"), str(ROOT / "models/stage1_reservation.c"),
                            str(ROOT / "models/pei_memory_placement.c"),
                            str(ROOT / "models/pei_memory_selection.c"),
                            str(ROOT / "recovered/pei_helpers.c"),
                            str(ROOT / "recovered/guid_equal.c"),
                            "-o", str(library)], check=True)
            lib = c.CDLL(str(library))
            model = lib.stage1_reservation_model
            model.argtypes = [c.POINTER(Input), c.c_void_p, c.c_void_p, c.c_uint32, c.POINTER(Result)]
            model.restype = c.c_uint32
            for f, actual in zip(cases, originals):
                projected = call_model(model, f, fallback)
                need(projected == actual, f"Stage1 reservation differs: {f!r}: {projected!r} != {actual!r}")
                digest.update(repr(projected).encode())
            select = lib.pei_memory_select_model
            select.argtypes = [c.c_void_p, c.POINTER(Selection)]
            select.restype = None
            placement = lib.pei_memory_placement_model
            placement.argtypes = [c.POINTER(PlacementInput), c.c_void_p, c.POINTER(PlacementResult)]
            placement.restype = c.c_uint32
            for f, fixture, expected in composed:
                produced = call_model(model, f, fallback)
                need(produced[0] == 0 and produced[9], "composed Stage1 publication failed")
                inputs = fixture._replace(reservation=produced[1],
                                          memory_hobs=hob_list(MEMORY_TYPE_GUID, produced[10]))
                actual = call_placement(select, placement, inputs)
                need(actual == expected, "composed Stage1 reservation and placement differ")
                digest.update(repr(actual).encode())
    static_defaults = {"feature_set": {}, "feature_clear": {}}
    for f, out in zip(cases, originals):
        if (f.table == fallback and f.locate_status == 0 and f.variable_status == 0x80000005
                and f.boot_status == 0 and f.gate and f.max_leaf == 0x80000001
                and f.pool_status == 0 and f.hob_available):
            group = "feature_set" if f.features & 0x4000000 else "feature_clear"
            static_defaults[group]["recovery" if f.boot_mode == 0x20 else "normal"] = out[1]
    return {"image_sha256": IMAGE,
            "ranges": [[a, b, hashlib.sha256(image[a:b]).hexdigest()] for a, b in RANGES],
            "entry_rva": ENTRY, "instruction_boundaries_crosschecked": len(code),
            "instruction_starts_visited": len(seen),
            "unvisited_rvas": sorted(pc - BASE for pc in code.keys() - seen),
            "cases_per_build": len(cases), "builds": ["-O0", "-O2"],
            "composed_placement_cases_per_build": len(composed),
            "published_hobs_per_build": sum(row[9] for row in originals),
            "fallback_cases_per_build": sum(row[5] for row in originals),
            "static_fallback_reservation_bytes": static_defaults,
            "projection_sha256": digest.hexdigest(),
            "scope": "Complete nonempty MemoryTypeInformation tables, synthetic variable, CPUID, PCD and PEI services; original ordinary helpers, reservation output and requested/created HOB bytes."}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("inventory", type=Path)
    p.add_argument("fd", type=Path)
    p.add_argument("--llvm-library", type=Path)
    args = p.parse_args()
    print(json.dumps(compare(args.inventory, args.fd.read_bytes(), args.llvm_library), indent=2))


if __name__ == "__main__":
    main()
