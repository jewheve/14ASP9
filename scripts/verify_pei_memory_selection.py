#!/usr/bin/env python3
"""Compare the range selection and memory-type budget within PEI."""

import argparse
import ctypes as c
import hashlib
from itertools import product
import json
from pathlib import Path
import random
import struct
import subprocess
import tempfile

from pcd_inventory import amd_stream
from verify_amd_map_builder import (BASE as BUILDER_BASE, IMAGE as BUILDER_IMAGE,
                                    RANGE as BUILDER_RANGE, BuilderCPU, Input, Result,
                                    WideCPU, call_model, fixtures as builder_fixtures)
from verify_apob_memory_map import check_llvm
from verify_pei_memory_reservation import (CPU_BASE as BASE, CPU_MEM as IMAGE,
                                           MEMORY_MAP_GUID, MEMORY_TYPE_GUID, pcd_defaults)
from verify_pmf7 import pinned
from verify_spd_cache_read import ROOT, STACK, PEI, code_ranges, need


SELECT = (0x34d, 0x571)
BUDGET = (0x664, 0x6cb)
ZERO = (0x260, 0x27d)
HOB_HELPERS = ((0xbf3, 0xc54), (0xd26, 0xd4a))
SELECT_RANGES = (SELECT, ZERO, *HOB_HELPERS)
BUDGET_RANGES = (BUDGET, *HOB_HELPERS)
HOB_LIST = 0x4000


def hob(kind, body):
    body += bytes((-len(body)) % 8)
    return struct.pack("<HHI", kind, len(body) + 8, 0) + body


def hob_list(guid, payload, decoys=True):
    result = hob(1, bytes(48))
    if decoys:
        for word in range(4):
            other = bytearray(guid.bytes_le)
            other[word * 4] ^= 1
            result += hob(4, bytes(other))
    if payload is not None:
        result += hob(4, guid.bytes_le + payload)
    return result + hob(0xffff, b"")


def map_payload(rows, header=None):
    if header is None:
        header = struct.pack("<18xI", len(rows))
    need(len(header) == 22 and struct.unpack_from("<I", header, 18)[0] == len(rows),
         "map header count mismatch")
    return header + b"".join(struct.pack("<QQII", *row, 0xa5a5a5a5) for row in rows)


class HobCPU(WideCPU):
    def __init__(self, code, image, entry, hobs):
        super().__init__(code, image, (0,), None, 0)
        self.pc = BASE + entry
        self.mem[HOB_LIST:HOB_LIST + len(hobs)] = hobs
        self.mem[STACK - 0x410:STACK] = b"\xa5" * 0x410
        self.hob_calls = 0

    def load(self, address, size):
        if BASE <= address <= BASE + len(self.image) - size:
            return int.from_bytes(self.image[address - BASE:address - BASE + size], "little")
        return super().load(address, size)

    def step(self):
        end, op, args = self.code[self.pc]
        if op == "rep" and args[0].startswith("stos "):
            self.visited.add(self.pc)
            size = 4 if "dword" in args[0] else 1
            count = self.r["ecx"]
            need(count * size <= 0x140 and not self.df, "unexpected zero helper operation")
            for _ in range(count):
                self.store(self.r["edi"], self.r["eax"], size)
                self.r["edi"] += size
            self.r["ecx"] = 0
            self.pc = end
        else:
            super().step()

    def call(self, target):
        if target == 0x09b8bb0a:
            self.hob_calls += 1
            self.r["eax"] = HOB_LIST
        else:
            need(target in self.code, "unexpected original HOB helper call")
            self.push(self.pc)
            self.pc = target

    def run_slice(self, end, stack):
        for _ in range(12000):
            if self.pc == BASE + end:
                break
            self.step()
        need(self.pc == BASE + end and self.r["esp"] == stack and self.hob_calls == 1,
             "original slice boundary or HOB service mismatch")


class SelectionCPU(HobCPU):
    def __init__(self, code, image, hobs):
        super().__init__(code, image, SELECT[0], hobs)
        self.r.update(ecx=PEI, edx=0x3000)

    def project(self):
        stack = ((STACK - 4) & ~7) - 0x3a8 - 16
        self.run_slice(SELECT[1], stack)
        largest = struct.unpack_from("<QQ", self.mem, stack + 0x20)
        counts = tuple(self.mem[stack + 0x14:stack + 0x18])
        groups = tuple(tuple(struct.unpack_from("<QQ", self.mem, stack + offset + i * 16)
                             for i in range(8)) for offset in (0x1b8, 0x238, 0x2b8, 0x338))
        return largest, counts, groups


class BudgetCPU(HobCPU):
    def __init__(self, code, image, hobs, status, mode):
        super().__init__(code, image, BUDGET[0], hobs)
        self.r.update(ebp=0, ebx=PEI)
        self.store(STACK + 0x1c, PEI, 4)
        self.status = status
        self.mode = mode
        self.boot_queries = 0

    def call(self, target):
        if target == 0x09b8bcb5:
            need(self.r["ecx"] == STACK + 0x64, "unexpected boot-mode output")
            self.store(self.r["ecx"], self.mode, 4)
            self.r["eax"] = self.status
            self.boot_queries += 1
        else:
            super().call(target)

    def project(self):
        self.run_slice(BUDGET[1], STACK)
        need(self.boot_queries <= 1, "unexpected number of boot-mode requests")
        return self.r["ebp"], bool(self.boot_queries)


class Pair(c.Structure):
    _fields_ = [("base", c.c_uint64), ("length", c.c_uint64)]


class Selection(c.Structure):
    _fields_ = [("largest_low", Pair), ("counts", c.c_uint8 * 4), ("groups", (Pair * 8) * 4)]

    def project(self):
        largest = self.largest_low.base, self.largest_low.length
        groups = tuple(tuple((row.base, row.length) for row in group) for group in self.groups)
        return largest, tuple(self.counts), groups


def select_model(model, hobs):
    output = Selection()
    buffer = c.create_string_buffer(hobs)
    model(buffer, c.byref(output))
    return output.project()


def budget_model(model, hobs, status, mode):
    queried = c.c_bool()
    value = model(c.create_string_buffer(hobs), status, mode, c.byref(queried))
    return value, queried.value


def selection_fixtures():
    patterns = [
        (), ((0, 0x1000, 1),),
        ((0x2000, 0x1000, 1), (0, 0x1000, 1)),
        ((0, 0x1000, 2), (0, 0x2000, 1), (0x4000, 0x3000, 1)),
        ((0xfffff000, 0x2000, 1), (0x100001000, 0x2000, 1)),
        ((0x100000000, 0x1000, 3), (0x1000, 0x2000, 4),
         (0x9000, 0, 1), (0x3000, 0x1000, 9), (0x4000, 0x2000, 11)),
        tuple((0x100000000 + i * 0x1000, 0x1000, 1) for i in reversed(range(12))),
        ((0, 0x1000, 1), (0x8000, 0x100000000, 1)),
    ]
    rng = random.Random(33)
    for _ in range(100):
        rows = [(rng.randrange(16) * 0x1000 + rng.randrange(3) * 0x100000000,
                 rng.randrange(9) * 0x1000, rng.choice((1, 2, 3, 4, 9, 11)))
                for _ in range(8)]
        rng.shuffle(rows)
        patterns.append(tuple(rows))
    return [hob_list(MEMORY_MAP_GUID, map_payload(rows), decoys)
            for rows, decoys in product(patterns, (False, True))]


def budget_fixtures(fd):
    database = amd_stream(fd)[0x6c84:0x6c84 + 14944]
    defaults = pcd_defaults(database)
    offset = defaults["table_offset"]
    rows = tuple(struct.iter_unpack("<II", database[offset:offset + defaults["table_length"]]))
    patterns = (None, (), rows, ((0, 0),), ((3, 1), (4, 17)),
                ((1, 0xffffffff), (2, 1)), ((1, 0x100000),),
                tuple((0, 1) for _ in range(254)))
    default_hobs = hob_list(MEMORY_TYPE_GUID,
                            b"".join(struct.pack("<II", *row) for row in (*rows, (16, 0))))
    cases = [(hob_list(MEMORY_TYPE_GUID, None if entries is None else
                     b"".join(struct.pack("<II", *row) for row in (*entries, (16, 0))),
                     decoys), status, mode)
            for entries, decoys, status, mode in product(
                patterns, (False, True), (0, 1, 0x80000007), (0, 0x20))]
    return cases, default_hobs


def compare(inventory, fd, llvm_library):
    path = inventory / "local-only/pe" / f"{IMAGE}.efi"
    image = pinned(path, IMAGE)
    ranges = (SELECT, BUDGET, ZERO, *HOB_HELPERS)
    code = code_ranges(path, image, BASE, ranges)
    if llvm_library is not None:
        check_llvm(code, image, llvm_library, BASE)
    need(image[0xea0:0xeb0] == MEMORY_MAP_GUID.bytes_le and
         image[0xe60:0xe70] == MEMORY_TYPE_GUID.bytes_le, "wrong memory HOB identities")
    select_cases = selection_fixtures()
    budget_cases, default_hobs = budget_fixtures(fd)
    select_seen, budget_seen = set(), set()

    def select_original(hobs):
        cpu = SelectionCPU(code, image, hobs)
        result = cpu.project()
        select_seen.update(cpu.visited)
        return result

    expected_select = [select_original(hobs) for hobs in select_cases]
    expected_budget = []
    for fixture in budget_cases:
        cpu = BudgetCPU(code, image, *fixture)
        expected_budget.append(cpu.project())
        budget_seen.update(cpu.visited)
    default_budgets = {}
    for (hobs, status, mode), (value, queried) in zip(budget_cases, expected_budget):
        if hobs == default_hobs and status == 0:
            need(queried, "default memory-type table did not request boot mode")
            default_budgets["recovery" if mode == 0x20 else "normal"] = value
    need(default_budgets == {"normal": 120127488, "recovery": 153681920},
         "unexpected budget for the pinned default memory-type table")

    # Compose the independently interpreted builder's actual defined payload
    # with the consumer, then use the two compiled C models on the same case.
    builder_path = inventory / "local-only/pe" / f"{BUILDER_IMAGE}.efi"
    builder_image = pinned(builder_path, BUILDER_IMAGE)
    builder_code = code_ranges(builder_path, builder_image, BUILDER_BASE, (BUILDER_RANGE,))
    composed = []
    for fixture in builder_fixtures():
        if not (fixture.create and fixture.copy and fixture.present and
                not fixture.locate_status and not fixture.provider_status):
            continue
        cpu = BuilderCPU(builder_code, builder_image, fixture)
        original = cpu.project()
        need(original[0] == 0, "composed builder did not succeed")
        hobs = hob_list(MEMORY_MAP_GUID, cpu.payload)
        composed.append((fixture, select_original(hobs)))

    digest = hashlib.sha256()
    with tempfile.TemporaryDirectory(prefix="pei-select-") as tmp:
        for optimization in ("-O0", "-O2"):
            library = Path(tmp) / f"select-{optimization}.so"
            subprocess.run(["gcc", optimization, "-std=c11", "-Wall", "-Wextra", "-Werror",
                            "-Wconversion", "-pedantic", "-fsanitize=undefined",
                            "-fno-sanitize-recover=all", "-fPIC", "-shared",
                            "-include", str(ROOT / "include/recovered.h"),
                            "-I", str(ROOT / "include"),
                            str(ROOT / "models/pei_memory_selection.c"),
                            str(ROOT / "models/amd_map_builder.c"),
                            str(ROOT / "recovered/pei_helpers.c"),
                            str(ROOT / "recovered/guid_equal.c"), "-o", str(library)], check=True)
            lib = c.CDLL(str(library))
            select = lib.pei_memory_select_model
            select.argtypes = [c.c_void_p, c.POINTER(Selection)]
            select.restype = None
            budget = lib.pei_memory_budget_model
            budget.argtypes = [c.c_void_p, c.c_uint32, c.c_uint32, c.POINTER(c.c_bool)]
            budget.restype = c.c_uint32
            builder = lib.amd_map_builder_model
            builder.argtypes = [c.POINTER(Input), c.POINTER(Result)]
            builder.restype = c.c_uint32
            for hobs, expected in zip(select_cases, expected_select):
                result = select_model(select, hobs)
                need(result == expected, "range selection differs")
                digest.update(repr(result).encode())
            for fixture, expected in zip(budget_cases, expected_budget):
                result = budget_model(budget, *fixture)
                need(result == expected, "memory-type budget differs")
                digest.update(repr(result).encode())
            for fixture, expected in composed:
                result = call_model(builder, fixture)
                need(result[0] == 0, "composed C builder failed")
                hobs = hob_list(MEMORY_MAP_GUID, map_payload(result[8], result[7]))
                actual = select_model(select, hobs)
                need(actual == expected, "composed builder and selection differ")
                digest.update(repr(actual).encode())

    def evidence(selected, seen):
        starts = {pc for pc in code if any(BASE + a <= pc < BASE + b for a, b in selected)}
        return {"ranges": [[a, b, hashlib.sha256(image[a:b]).hexdigest()] for a, b in selected],
                "instruction_starts": len(starts), "visited_instruction_starts": len(seen),
                "unvisited_rvas": sorted(pc - BASE for pc in starts - seen)}

    return {
        "image_sha256": IMAGE, "builds": ["-O0", "-O2"],
        "instruction_boundaries_crosschecked": len(code),
        "instruction_starts_visited": len(select_seen | budget_seen),
        "selection": {**evidence(SELECT_RANGES, select_seen),
                      "cases_per_build": len(select_cases) + len(composed),
                      "composed_cases_per_build": len(composed)},
        "budget": {**evidence(BUDGET_RANGES, budget_seen), "cases_per_build": len(budget_cases)},
        "static_default_budget_bytes": default_budgets,
        "projection_sha256": digest.hexdigest(),
        "scope": "Complete synthetic map HOBs and terminated memory-type lists; original HOB traversal, range selection and budget slices with simulated PEI services."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("fd", type=Path)
    parser.add_argument("--llvm-library", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.inventory, args.fd.read_bytes(), args.llvm_library), indent=2))


if __name__ == "__main__":
    main()
