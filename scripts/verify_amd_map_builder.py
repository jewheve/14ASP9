#!/usr/bin/env python3
"""Compare the AMD memory-map builder against its original IA-32 instructions."""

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

from pcd_inventory import amd_stream, parse
from verify_amd_memory_map_source import PPI
from verify_apob_memory_map import check_llvm
from verify_pei_memory_reservation import MEMORY_MAP_BASE as BASE, MEMORY_MAP_PE as IMAGE
from verify_pei_memory_reservation import MEMORY_MAP_GUID, token
from verify_pmf7 import pinned
from verify_spd_cache_read import (CacheCPU, ROOT, STACK, STOP, PEI, SERVICES,
                                  SAVED_REGISTERS, code_ranges, need)
from verify_spd_read_request import MAIN_STREAM


RANGE = (0x3a6, 0xaaa)
LOCATE = 0x2400
GET_MAP = 0x2404
GET_PCD = 0x2408
INTERFACE = 0x2500
PCD = 0x2600
META = 0x2800
ROWS = 0x4000
HOB = 0x6000
PCD_NAMESPACE = "7788adf0-9788-4a3f-83fa-cb512e7cf8dd"
PCD_TOKEN = 0x4120c


class WideCPU(CacheCPU):
    """Extend the existing restricted IA-32 interpreter for limb arithmetic."""

    def step(self):
        end, op, args = self.code[self.pc]
        if op not in ("adc", "sbb", "dec", "neg", "imul"):
            return super().step()
        self.visited.add(self.pc)
        self.pc = end
        if op == "imul":
            self.write(args[0], self.read(args[1]) * self.read(args[2]))
            return  # Flags are overwritten before use in the audited paths.
        dest = args[0]
        first = self.read(dest)
        width = self.width(dest)
        if op == "dec":
            carry = self.c
            self.cmp(first, 1, width)
            self.c = carry
            self.write(dest, first - 1)
        elif op == "neg":
            self.cmp(0, first, width)
            self.write(dest, -first)
        else:
            second = self.read(args[1])
            carry = int(self.c)
            result = first + second + carry if op == "adc" else first - second - carry
            sign = 1 << (width - 1)
            self.c = result >= 2 * sign or result < 0
            self.z = result % (2 * sign) == 0
            self.s = bool(result & sign)
            self.o = bool(((~(first ^ second) if op == "adc" else first ^ second)
                           & (first ^ result) & sign))
            self.write(dest, result)


class Fixture(NamedTuple):
    ranges: tuple
    top: int
    flag: bool
    create: bool
    copy: bool
    locate_status: int = 0
    provider_status: int = 0
    present: bool = True


METADATA = bytes((i * 37 + 11) % 256 for i in range(20))


class BuilderCPU(WideCPU):
    def __init__(self, code, image, fixture):
        super().__init__(code, image, (0,), None, 0)
        self.pc = BASE + RANGE[0]
        self.r.update(ecx=PEI, edx=META)
        self.store(STACK, STOP, 4)
        self.store(SERVICES + 0x20, LOCATE, 4)
        self.store(INTERFACE + 0x34, GET_MAP, 4)
        self.store(PCD + 4, GET_PCD, 4)
        self.mem[META:META + 20] = METADATA
        for index, row in enumerate(fixture.ranges):
            struct.pack_into("<QQII", self.mem, ROWS + 24 * index, *row, 0xa5a5a5a5)
        self.fixture = fixture
        self.pcd_reads = 0
        self.diagnostics = 0
        self.payload = None
        self.copied = False

    def load(self, address, size):
        if BASE <= address <= BASE + len(self.image) - size:
            return int.from_bytes(self.image[address - BASE:address - BASE + size], "little")
        return super().load(address, size)

    def call(self, target):
        stack = self.r["esp"]
        f = self.fixture
        if target == LOCATE:
            need(self.load(stack, 4) == PEI and self.load(stack + 4, 4) == 0x09c0ff60,
                 "wrong memory-map PPI request")
            need(self.image[0x11a0:0x11b0] == PPI.bytes_le, "wrong PPI GUID")
            self.r["eax"] = f.locate_status
            if not f.locate_status:
                self.store(self.load(stack + 16, 4), INTERFACE, 4)
        elif target == GET_MAP:
            need(self.load(stack, 4) == PEI, "wrong PPI services argument")
            self.r["eax"] = f.provider_status
            if not f.provider_status and f.present:
                self.store(self.load(stack + 4, 4), len(f.ranges), 4)
                self.store(self.load(stack + 8, 4), f.top, 8)
                self.store(self.load(stack + 12, 4), ROWS, 4)
        elif target == 0x09c0f92b:
            self.r["eax"] = PCD
        elif target == GET_PCD:
            need((self.load(stack, 4), self.load(stack + 4, 4)) ==
                 (0x09c0ff20, PCD_TOKEN), "wrong PCD request")
            self.r["eax"] = int(f.flag)
            self.pcd_reads += 1
        elif target == 0x09c0f915:
            need(self.r["ecx"] == 0x10460215, "unexpected diagnostic")
            self.diagnostics += 1
        elif target == 0x09c0fa5d:
            # The audited helper's fixed shift by 32 supplies logging values.
            self.r["eax"], self.r["edx"] = self.load(stack + 4, 4), 0
        elif target == 0x09c0fa03:
            need(self.r["ecx"] == 0x09c0ff10, "wrong output GUID")
            need(self.image[0x1150:0x1160] == MEMORY_MAP_GUID.bytes_le, "wrong HOB GUID bytes")
            length = self.r["edx"]
            need(22 <= length <= 22 + 20 * 24 and (length - 22) % 24 == 0,
                 "unexpected HOB payload length")
            self.payload = bytes(self.mem[stack + 0x50:stack + 0x50 + length])
            self.r["eax"] = HOB if f.create else 0
        elif target == 0x09c0fe2d:
            need(self.r["ecx"] == HOB and self.load(stack, 4) == len(self.payload),
                 "unexpected HOB copy destination or length")
            source = self.r["edx"]
            need(bytes(self.mem[source:source + len(self.payload)]) == self.payload,
                 "original changed payload between allocation and copy")
            self.copied = True
            self.r["eax"] = HOB if f.copy else 0
        else:
            need(target == 0x09c0f945, "unexpected original target")

    def project(self):
        for _ in range(6000):
            if self.pc == STOP:
                break
            self.step()
        need(self.pc == STOP and self.r["esp"] == STACK + 4, "original stack mismatch")
        need(all(self.r[name] == value for name, value in SAVED_REGISTERS.items()),
             "original callee-saved register mismatch")
        if self.payload is None:
            return self.r["eax"], 0, 0, self.pcd_reads, self.diagnostics, False, False, b"", ()
        count = struct.unpack_from("<I", self.payload, 18)[0]
        need(len(self.payload) == 22 + 24 * count, "inconsistent original payload count")
        records = tuple(struct.unpack_from("<QQI", self.payload, 22 + i * 24)
                        for i in range(count))
        return (self.r["eax"], count, len(self.payload), self.pcd_reads, self.diagnostics,
                True, self.copied, self.payload[:22], records)


class Range(c.Structure):
    _fields_ = [("base", c.c_uint64), ("length", c.c_uint64), ("type", c.c_uint32)]


class Input(c.Structure):
    _fields_ = [("locate_status", c.c_uint32), ("provider_status", c.c_uint32),
                ("records_present", c.c_bool), ("pcd_flag", c.c_bool),
                ("create_available", c.c_bool), ("copy_returns_pointer", c.c_bool),
                ("count", c.c_uint32), ("top", c.c_uint64),
                ("metadata", c.c_uint8 * 20), ("ranges", Range * 8)]


class Result(c.Structure):
    _fields_ = [("count", c.c_uint32), ("payload_length", c.c_uint32),
                ("pcd_reads", c.c_uint32), ("zero_length_diagnostics", c.c_uint32),
                ("request_hob", c.c_bool), ("copy_payload", c.c_bool),
                ("header", c.c_uint8 * 22), ("ranges", Range * 20)]


def call_model(model, fixture):
    f = fixture
    inp = Input(f.locate_status, f.provider_status, f.present, f.flag, f.create, f.copy,
                len(f.ranges), f.top, (c.c_uint8 * 20).from_buffer_copy(METADATA))
    for i, row in enumerate(f.ranges):
        inp.ranges[i] = Range(*row)
    out = Result()
    status = model(c.byref(inp), c.byref(out))
    rows = tuple((row.base, row.length, row.type) for row in out.ranges[:out.count])
    return (status, out.count, out.payload_length, out.pcd_reads, out.zero_length_diagnostics,
            out.request_hob, out.copy_payload, bytes(out.header) if out.request_hob else b"", rows)


def fixtures():
    patterns = [((0, 0x1000, kind),) for kind in (0, 1, 2, 8, 17, 31)]
    patterns.extend([
        ((0x1000, 0x2000, 0),),
        ((0, 0x1000, 0), (0x1000, 0x3000, 0), (0x6000, 0x1000, 0)),
        ((0x1000, 0x1000, 0), (0x4000, 0x1000, 1), (0x7000, 0x1000, 0)),
        ((0, 0x1000, 3), (0x2000, 0x1000, 8), (0x4000, 0, 17)),
        ((0xfffff000, 0x2000, 0), (0x100004000, 0x5000, 0)),
        ((0, 0x200000000, 1), (0x200001000, 0x1000, 31)),
        ((0, 0x100000000, 0),),
        ((0, 0, 0), (0x1000, 0x1000, 2)),
    ])
    cases = []
    for rows in patterns:
        end = rows[-1][0] + rows[-1][1]
        for top, flag, create, copy in product(
                (end, end + 0x3000, max(0, end - 0x1000)),
                (False, True), (False, True), (False, True)):
            cases.append(Fixture(rows, top, flag, create, copy))
    rows = patterns[0]
    cases.extend([Fixture(rows, 0x1000, True, True, True, locate_status=0x8000000e),
                  Fixture(rows, 0x1000, True, True, True, provider_status=0x80000009),
                  Fixture(rows, 0x1000, True, True, True, present=False),
                  Fixture((), 0x1000, True, True, True)])
    return cases


def pcd_evidence(inventory, fd):
    results = []
    databases = (amd_stream(fd)[0x6c84:0x6c84 + 14944],
                 pinned(inventory.parent / "decoded-main.bin", MAIN_STREAM)[0x8ccdc:0x8ccdc + 65936])
    for phase, database in zip(("PEI", "DXE"), databases):
        index = parse(database)
        row = token(index, PCD_NAMESPACE, PCD_TOKEN)
        need(row["storage"] == "DATA" and row["datum_type"] == "UINT8" and
             row["state"] == "initialized", "wrong PCD type")
        value = database[row["offset"]]
        need(value == 1, "unexpected static value")
        results.append({"phase": phase, "local_token": row["local_token"],
                        "value": value, "database_sha256": index["sha256"]})
    return results


def compare(inventory, fd, llvm_library):
    path = inventory / "local-only/pe" / f"{IMAGE}.efi"
    image = pinned(path, IMAGE)
    code = code_ranges(path, image, BASE, (RANGE,))
    if llvm_library is not None:
        check_llvm(code, image, llvm_library, BASE)
    cases = fixtures()
    visited = set()
    originals = []
    digest = hashlib.sha256()
    for fixture in cases:
        cpu = BuilderCPU(code, image, fixture)
        originals.append(cpu.project())
        visited.update(cpu.visited)
    with tempfile.TemporaryDirectory(prefix="map-builder-") as tmp:
        for optimization in ("-O0", "-O2"):
            library = Path(tmp) / f"map-{optimization}.so"
            subprocess.run(["gcc", optimization, "-std=c11", "-Wall", "-Wextra", "-Werror",
                            "-Wconversion", "-pedantic", "-fsanitize=undefined",
                            "-fno-sanitize-recover=all", "-fPIC", "-shared",
                            "-I", str(ROOT / "include"), str(ROOT / "models/amd_map_builder.c"),
                            "-o", str(library)], check=True)
            model = c.CDLL(str(library)).amd_map_builder_model
            model.argtypes = [c.POINTER(Input), c.POINTER(Result)]
            model.restype = c.c_uint32
            for fixture, original in zip(cases, originals):
                actual = call_model(model, fixture)
                need(actual == original, f"map builder mismatch for {fixture!r}: {actual!r} != {original!r}")
                digest.update(repr((fixture, actual)).encode())
    return {"image_sha256": IMAGE, "range": RANGE,
            "range_sha256": hashlib.sha256(image[slice(*RANGE)]).hexdigest(),
            "instruction_starts": len(code), "visited_instruction_starts": len(visited),
            "unvisited_rvas": sorted(pc - BASE for pc in code.keys() - visited),
            "builds": ["-O0", "-O2"], "cases_per_build": len(cases),
            "projection_sha256": digest.hexdigest(), "pcd_namespace": PCD_NAMESPACE,
            "pcd_token": PCD_TOKEN, "pcd_defaults": pcd_evidence(inventory, fd),
            "debug_type_labels": {
                str(kind): image[address - BASE:address - BASE + 80].decode(
                    "utf-16-le", errors="replace").split("\0")[0]
                for kind, address in ((1, 0x9c10088), (2, 0x9c1009c), (3, 0x9c100a4),
                                      (4, 0x9c100fc), (9, 0x9c100b0), (11, 0x9c100d8))},
            "scope": "Sorted complete synthetic range maps, mocked PPI/PCD/HOB services, defined payload fields and original return status."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("fd", type=Path)
    parser.add_argument("--llvm-library", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.inventory, args.fd.read_bytes(), args.llvm_library), indent=2))


if __name__ == "__main__":
    main()
