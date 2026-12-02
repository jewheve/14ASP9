#!/usr/bin/env python3
"""Compare a reconstructed memory-map PPI with the pinned IA-32 provider."""

import argparse
import ctypes as c
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from typing import NamedTuple

from verify_amd_memory_map_source import APOB_HOB, PROVIDER, PROVIDER_BASE, audit
from verify_pei_memory_reservation import MEMORY_MAP_BASE, MEMORY_MAP_PE
from verify_pmf7 import pinned
from verify_spd_cache_read import (CacheCPU, STACK, STOP, PEI, SERVICES,
                                  SAVED_REGISTERS, code_ranges, need)


ROOT = Path(__file__).resolve().parents[1]
BASE = PROVIDER_BASE
ENTRY = BASE + 0x39e
RANGES = ((0x220, 0x259), (0x39e, 0x433), (0x518, 0x80f),
          (0xaf2, 0xb4c), (0xbb2, 0xbd6))
HOB = 0x6200
HEAP = 0x5200
HEAP_SIZE = 0x400
ALLOCATE = 0x2308
COUNT, FIELD, RECORDS = 0x7000, 0x7004, 0x700c
STATE = BASE + 0x1088
INITIAL_STATE, INITIAL_COUNT, INITIAL_FIELD = 0x12345678, 0x3456789a, 0x89abcdef01234567
INITIAL_RECORDS = 0x1234
GUARD = b"\xa5" * (HEAP_SIZE + 16)
SIGNATURE = 0x424f5041


def hob(kind, body):
    return struct.pack("<HHI", kind, 8 + len(body), 0) + body


def guid_hob(guid, address, support, length):
    return hob(4, guid + struct.pack("<B3xIQ", support, length, address))


class Fixture(NamedTuple):
    hob_case: str
    header_case: str
    entries: tuple
    address: int
    allocation_status: int
    mutate: bool

    def inputs(self):
        first = 0x20
        apob = bytearray(first)
        offsets = []
        for index, (group, kind, instance, count) in enumerate(self.entries):
            size = max(0x1f0, 0x1d8 + 24 * count)
            row = bytearray((i * 37 + index * 61) & 0xff for i in range(size))
            struct.pack_into("<4I", row, 0, group, kind, instance, size)
            struct.pack_into("<QI", row, 0x30, 0x0123456789abcdef + index, count)
            offsets.append(len(apob))
            apob.extend(row)
        version = {"old": 4, "new": 9}.get(self.header_case, 5)
        declared_size = {"zero-length": 0, "sentinel-length": 0xffffffff}.get(
            self.header_case, len(apob))
        signature = 0 if self.header_case == "bad-signature" else SIGNATURE
        struct.pack_into("<4I", apob, 0, signature, version, declared_size, first)
        # Use ordinary, terminating HOB lists. Exercise each GUID word mismatch.
        guid = APOB_HOB.bytes_le
        list_data = hob(1, bytes(48))
        for word in range(4):
            wrong = bytearray(guid)
            wrong[word * 4] ^= 0x80
            list_data += guid_hob(bytes(wrong), self.address, 1, len(apob))
        reported_size = len(apob) + 16 if self.hob_case == "different-reported-size" else len(apob)
        supported = guid_hob(guid, self.address, 1, reported_size)
        disabled = guid_hob(guid, self.address, 0, len(apob))
        if self.hob_case in ("supported", "different-reported-size"):
            list_data += supported + disabled
        elif self.hob_case == "disabled":
            list_data += disabled
        elif self.hob_case == "disabled-first":
            list_data += disabled + supported
        elif self.hob_case == "supported-only":
            list_data = hob(1, bytes(48)) + supported
        else:
            need(self.hob_case == "missing", "unknown HOB fixture")
        return list_data + hob(0xffff, b""), bytes(apob), offsets


class MapCPU(CacheCPU):
    """Interpret the actual PPI, selectors, HOB traversal and ordinary copy helpers."""

    def __init__(self, code, image, fixture):
        super().__init__(code, image, (0,), None, 0)
        self.pc = ENTRY
        self.fixture = fixture
        self.address = fixture.address & 0xffffffff
        self.hobs, self.apob, self.offsets = fixture.inputs()
        need(self.address + len(self.apob) < HEAP - 8, "fixture memory overlap")
        self.mem[self.address:self.address + len(self.apob)] = self.apob
        self.mem[HOB:HOB + len(self.hobs)] = self.hobs
        self.mem[HEAP - 8:HEAP + HEAP_SIZE + 8] = GUARD
        self.store(SERVICES + 0x4c, ALLOCATE, 4)
        self.store(COUNT, INITIAL_COUNT, 4)
        self.store(FIELD, INITIAL_FIELD, 8)
        self.store(RECORDS, INITIAL_RECORDS, 4)
        for n, value in enumerate((STOP, PEI, COUNT, FIELD, RECORDS)):
            self.store(STACK + n * 4, value, 4)
        self.state = INITIAL_STATE
        self.trace = []
        self.mapped = False

    def load(self, address, size):
        if BASE <= address <= BASE + len(self.image) - size:
            return int.from_bytes(self.image[address - BASE:address - BASE + size], "little")
        if self.address <= address < self.address + len(self.apob) and not self.mapped:
            need(address == self.address, "first read did not use the APOB base")
            self.trace.append(("map", address))
            self.mapped = True
        return super().load(address, size)

    def write(self, operand, value):
        if operand == f"dword ptr ds:{STATE:#x}":
            self.state = value & 0xffffffff
        else:
            super().write(operand, value)

    def step(self):
        end, op, args = self.code[self.pc]
        if op == "imul":
            self.visited.add(self.pc)
            self.write(args[0], self.read(args[1]) * self.read(args[2]))
            self.pc = end  # The following addition overwrites flags.
        elif op == "jns":
            self.visited.add(self.pc)
            self.pc = end if self.s else int(args[0], 0)
        else:
            super().step()

    def move_string(self, size):
        count = self.r["ecx"]
        need(count * size <= HEAP_SIZE, "unexpected original copy length")
        step = -size if self.df else size
        for _ in range(count):
            self.store(self.r["edi"], self.load(self.r["esi"], size), size)
            self.r["esi"] += step
            self.r["edi"] += step
        self.r["ecx"] = 0

    def call(self, target):
        stack, ecx = self.r["esp"], self.r["ecx"]
        if target == 0x09bd04c9:
            self.trace.append(("hob-list",))
            self.r["eax"] = HOB
        elif target == 0x09bd02ba:
            self.trace.append(("diagnostic", ecx))
        elif target == ALLOCATE:
            need(self.load(stack, 4) == PEI, "wrong PEI services pointer")
            size = self.load(stack + 4, 4)
            need(0 < size <= HEAP_SIZE, "unexpected allocation length")
            self.trace.append(("allocate", size))
            self.r["eax"] = self.fixture.allocation_status
            if self.fixture.allocation_status == 0:
                self.store(self.load(stack + 8, 4), HEAP, 4)
                if self.fixture.mutate:
                    mutate_records(self.mem, self.address, self.offsets)
        elif target != 0x09bd05d6:  # Logging is external to this comparison.
            need(target in self.code, "unexpected original call")
            self.push(self.pc)
            self.pc = target

    def project(self):
        for _ in range(2500):
            if self.pc == STOP:
                break
            self.step()
        need(self.pc == STOP and self.r["esp"] == STACK + 4, "original did not return")
        need(all(self.r[name] == value for name, value in SAVED_REGISTERS.items()),
             "original did not preserve callee-saved registers")
        need(not self.df, "original direction flag changed")
        pointer = self.load(RECORDS, 4)
        result = (self.r["eax"], self.state, self.load(COUNT, 4), self.load(FIELD, 8),
                  pointer if pointer == INITIAL_RECORDS else pointer - HEAP,
                  self.trace, bytes(self.mem[HEAP - 8:HEAP + HEAP_SIZE + 8]))
        return result


def mutate_records(buffer, base, offsets):
    """A successful synthetic allocator can update the source fields."""
    for offset in offsets:
        position = base + offset
        count, = struct.unpack_from("<I", buffer, position + 0x38)
        struct.pack_into("<QI", buffer, position + 0x30, 0xfedcba9876543210, max(count - 1, 0))


LIST_FN = c.CFUNCTYPE(c.c_void_p, c.c_void_p)
MAP_FN = c.CFUNCTYPE(c.c_void_p, c.c_void_p, c.c_uint32)
ALLOC_FN = c.CFUNCTYPE(c.c_uint32, c.c_void_p, c.c_size_t, c.POINTER(c.c_void_p))
DIAG_FN = c.CFUNCTYPE(None, c.c_void_p, c.c_uint32)


class Services(c.Structure):
    _fields_ = [("hob_list", LIST_FN), ("map_apob", MAP_FN),
                ("allocate", ALLOC_FN), ("diagnostic", DIAG_FN)]


def compiled_projection(model, fixture):
    hobs, apob, offsets = fixture.inputs()
    hob_buffer = c.create_string_buffer(hobs)
    apob_buffer = (c.c_ubyte * len(apob)).from_buffer_copy(apob)
    heap = (c.c_ubyte * len(GUARD)).from_buffer_copy(GUARD)
    heap_base = c.addressof(heap) + 8
    trace = []

    @LIST_FN
    def hob_list(_):
        trace.append(("hob-list",))
        return c.addressof(hob_buffer)

    @MAP_FN
    def read_apob(_, address):
        trace.append(("map", address))
        return c.addressof(apob_buffer)

    @ALLOC_FN
    def allocate(_, size, output):
        trace.append(("allocate", size))
        if fixture.allocation_status == 0:
            if size > HEAP_SIZE:
                return 0x80000009
            output[0] = heap_base
            if fixture.mutate:
                mutate_records(apob_buffer, 0, offsets)
        return fixture.allocation_status

    @DIAG_FN
    def diagnostic(_, code):
        trace.append(("diagnostic", code))

    services = Services(hob_list, read_apob, allocate, diagnostic)
    state, count = c.c_uint32(INITIAL_STATE), c.c_uint32(INITIAL_COUNT)
    field, records = c.c_uint64(INITIAL_FIELD), c.c_void_p(INITIAL_RECORDS)
    status = model(c.byref(services), None, c.byref(state), c.byref(count),
                   c.byref(field), c.byref(records))
    pointer = records.value
    return (status, state.value, count.value, field.value,
            pointer if pointer == INITIAL_RECORDS else pointer - heap_base, trace, bytes(heap))


def fixtures():
    patterns = ((), ((8, 9, 0, 2),), ((9, 8, 0, 2),), ((9, 9, 1, 2),),
                ((9, 9, 0, 0),), ((9, 9, 0, 1),), ((9, 9, 0, 6),),
                ((9, 9, 0, 3), (9, 9, 0, 1)),
                ((9, 9, 2, 1), (9, 8, 0, 2), (9, 9, 0, 3), (9, 9, 1, 2)))
    return [Fixture(*args) for args in product(
        ("missing", "disabled", "disabled-first", "supported-only", "supported",
         "different-reported-size"),
        ("valid", "new", "old", "bad-signature", "zero-length", "sentinel-length"),
        patterns, (0x3200, 0x1122334400003500),
        (0, 0x80000009, 1), (False, True))]


def check_llvm(code, image, library, base=BASE):
    """Independent instruction-length comparison with the LLVM C API."""
    lib = c.CDLL(str(library))
    for part in ("TargetInfo", "Target", "TargetMC", "Disassembler"):
        getattr(lib, f"LLVMInitializeX86{part}")()
    lib.LLVMCreateDisasm.argtypes = [c.c_char_p, c.c_void_p, c.c_int, c.c_void_p, c.c_void_p]
    lib.LLVMCreateDisasm.restype = c.c_void_p
    lib.LLVMDisasmInstruction.argtypes = [
        c.c_void_p, c.c_void_p, c.c_uint64, c.c_uint64, c.c_char_p, c.c_size_t]
    lib.LLVMDisasmInstruction.restype = c.c_size_t
    lib.LLVMDisasmDispose.argtypes = [c.c_void_p]
    context = lib.LLVMCreateDisasm(b"i386-unknown-none", None, 0, None, None)
    need(context, "LLVM disassembler failed")
    try:
        printable = c.create_string_buffer(256)
        for pc, (end, _, _) in code.items():
            raw = image[pc - base:pc - base + 15]
            width = lib.LLVMDisasmInstruction(context, c.create_string_buffer(raw),
                                             len(raw), pc, printable, len(printable))
            need(width == end - pc, f"LLVM boundary disagreement at RVA {pc - base:#x}")
    finally:
        lib.LLVMDisasmDispose(context)


def compare(path, llvm_library=None):
    image = pinned(path, PROVIDER)
    code = code_ranges(path, image, BASE, RANGES)
    need(image[0xed0:0xee0] == APOB_HOB.bytes_le, "unexpected APOB HOB GUID")
    if llvm_library is not None:
        check_llvm(code, image, llvm_library)
        print(f"LLVM agrees on {len(code)} instruction boundaries", file=sys.stderr)
    cases = fixtures()
    visited = set()
    result_digest = hashlib.sha256()
    outcomes = {}
    published = empty = 0
    with tempfile.TemporaryDirectory(prefix="apob-map-") as tmp:
        originals = []
        for fixture in cases:
            cpu = MapCPU(code, image, fixture)
            original = cpu.project()
            visited.update(cpu.visited)
            originals.append(original)
            status = f"{original[0]:#010x}"
            outcomes[status] = outcomes.get(status, 0) + 1
            published += original[4] == 0x40
            empty += original[0] == 0 and original[4] == INITIAL_RECORDS
        for optimization in ("-O0", "-O2"):
            library = Path(tmp) / f"map-{optimization}.so"
            subprocess.run(["gcc", optimization, "-std=c11", "-Wall", "-Wextra", "-Werror",
                            "-Wconversion", "-pedantic", "-fsanitize=undefined",
                            "-fno-sanitize-recover=all", "-fPIC", "-shared",
                            "-include", str(ROOT / "include/recovered.h"),
                            "-I", str(ROOT / "include"), str(ROOT / "models/apob_memory_map.c"),
                            str(ROOT / "recovered/pei_helpers.c"), str(ROOT / "recovered/guid_equal.c"),
                            "-o", str(library)], check=True)
            model = c.CDLL(str(library)).apob_memory_map_model
            model.argtypes = [c.POINTER(Services), c.c_void_p, c.POINTER(c.c_uint32),
                              c.POINTER(c.c_uint32), c.POINTER(c.c_uint64), c.POINTER(c.c_void_p)]
            model.restype = c.c_uint32
            for fixture, original in zip(cases, originals):
                actual = compiled_projection(model, fixture)
                need(original == actual, f"APOB memory map differs: {fixture!r}")
                result_digest.update(repr((fixture, actual[:6])).encode())
                result_digest.update(actual[6])
    return {"image_sha256": PROVIDER, "entry_rva": ENTRY - BASE,
            "ranges": [[a, b, hashlib.sha256(image[a:b]).hexdigest()] for a, b in RANGES],
            "instruction_starts": len(code), "visited_instruction_starts": len(visited),
            "unvisited_rvas": sorted(pc - BASE for pc in code.keys() - visited),
            "builds": ["-O0", "-O2"], "cases_per_build": len(cases),
            "outcomes_per_build": dict(sorted(outcomes.items())),
            "published_ranges_per_build": published, "empty_success_per_build": empty,
            "projection_sha256": result_digest.hexdigest(),
            "scope": "Terminating HOB lists, mapped complete APOB records, synthetic allocation and diagnostics; original PPI and ordinary-memory helpers interpreted."}


def verify_caller(path, llvm_library):
    image = pinned(path, MEMORY_MAP_PE)
    ranges = ((0x3a6, 0x425),)
    result = audit(path, image, MEMORY_MAP_BASE, ranges, (
        (0x09c0f185, "xor", "ebx", "ebx"),
        (0x09c0f198, "mov", "dword ptr [esp+0x24]", "ebx"),
        (0x09c0f1b3, "lea", "eax", "[esp+0x24]"),
        (0x09c0f1b8, "lea", "eax", "[esp+0x4c]"),
        (0x09c0f1bd, "lea", "eax", "[esp+0x3c]"),
        (0x09c0f1c7, "call", "dword ptr [eax+0x34]"),
        (0x09c0f1d5, "cmp", "dword ptr [esp+0x24]", "ebx"),
        (0x09c0f1db, "mov", "eax", "0x8000000e"),
    ))
    if llvm_library is not None:
        code = code_ranges(path, image, MEMORY_MAP_BASE, ranges)
        check_llvm(code, image, llvm_library, MEMORY_MAP_BASE)
    print(f"Verified {result['instruction_boundaries_checked']} caller instruction boundaries",
          file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("--llvm-library", type=Path)
    args = parser.parse_args()
    folder = args.inventory / "local-only/pe"
    verify_caller(folder / f"{MEMORY_MAP_PE}.efi", args.llvm_library)
    print(json.dumps(compare(folder / f"{PROVIDER}.efi", args.llvm_library), indent=2))


if __name__ == "__main__":
    main()
