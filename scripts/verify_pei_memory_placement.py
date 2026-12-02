#!/usr/bin/env python3
"""Compare the PEI placement, resource HOBs and installation-call arguments."""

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
import uuid

from verify_amd_memory_map_source import audit
from verify_apob_memory_map import check_llvm
from verify_pei_memory_reservation import STAGE1, STAGE1_BASE
from verify_pei_memory_selection import (BASE, IMAGE, ZERO, HOB_HELPERS, SELECT_RANGES,
                                         HobCPU, SelectionCPU, Selection, budget_fixtures,
                                         hob_list, map_payload, MEMORY_MAP_GUID, MEMORY_TYPE_GUID)
from verify_pmf7 import pinned
from verify_spd_cache_read import ROOT, STACK, PEI, SERVICES, code_ranges, need


PLACEMENT = (0x571, 0x988)
RESOURCE = (0xc8c, 0xcd7)
RANGES = (PLACEMENT, RESOURCE, ZERO, *HOB_HELPERS)
PLATFORM_PPI, STAGE1_PPI, LAYOUT_PPI = 0x2600, 0x2700, 0x2800
PLATFORM_CALL, STAGE1_CALL, LAYOUT_CALL, INSTALL_CALL = 0x2900, 0x2904, 0x2908, 0x290c
HEAP = 0x6000
LAYOUT_BASE, LAYOUT_LENGTH = 0x200000, 0x12340000
PLATFORM_GUID = uuid.UUID("30eb2979-b0f7-4d60-b2dc-1a2c96ceb1f4")
LAYOUT_GUID = uuid.UUID("3acf33ee-d892-40f4-a2fc-3854d2e1323d")
CHIPSET_GUID = uuid.UUID("544c6934-1616-4ae5-90d0-b1dc3844ba27")
CHIPSET_IMAGE = "a895b387165514538b11b12039d05db6f7fa8081f9c72d8847525335909e0ef9"
CHIPSET_BASE = 0x09b84e40
STATIC_PLATFORM_WORD = 0x80050101


class Fixture(NamedTuple):
    map_hobs: bytes
    selection: tuple
    memory_hobs: bytes
    reservation: int
    platform_word: int
    selector: int
    layout_status: int
    boot_status: int
    boot_mode: int
    failed_mask: int
    install_status: int


class PlacementCPU(HobCPU):
    def __init__(self, code, image, fixture):
        super().__init__(code, image, PLACEMENT[0], fixture.memory_hobs)
        self.fixture = fixture
        self.r.update(ecx=0, ebx=0)
        self.store(STACK + 0x1c, PEI, 4)
        self.store(STACK + 0x68, fixture.selector, 4)
        largest, counts, groups = fixture.selection
        struct.pack_into("<QQ", self.mem, STACK + 0x20, *largest)
        self.mem[STACK + 0x14:STACK + 0x18] = bytes(counts)
        self.mem[STACK + 0x80:STACK + 0x1c0] = bytes(0x140)
        for offset, group in zip((0x1b8, 0x238, 0x2b8, 0x338), groups):
            for i, row in enumerate(group):
                struct.pack_into("<QQ", self.mem, STACK + offset + i * 16, *row)
        for pointer, call in ((PLATFORM_PPI, PLATFORM_CALL), (STAGE1_PPI, STAGE1_CALL),
                              (LAYOUT_PPI, LAYOUT_CALL), (SERVICES + 0x44, INSTALL_CALL)):
            self.store(pointer, call, 4)
        self.resources = []
        self.resource_allocations = 0
        self.boot_queries = 0
        self.layout_input = None
        self.install = None
        self.ppi_requests = []

    def step(self):
        end, op, args = self.code[self.pc]
        if op == "not":
            self.visited.add(self.pc)
            self.write(args[0], ~self.read(args[0]))
            self.pc = end
        else:
            super().step()

    def call(self, target):
        stack = self.r["esp"]
        f = self.fixture
        if target == 0x09b8bc8a:
            guid_address = self.r["ecx"]
            pointer, offset = {
                0x09b8be30: (PLATFORM_PPI, 0x5c),
                0x09b8bdf0: (STAGE1_PPI, 0x60),
                0x09b8be10: (LAYOUT_PPI, 0x30),
            }[guid_address]
            need(self.load(stack + 4, 4) == STACK + offset, "wrong PPI output pointer")
            self.store(STACK + offset, pointer, 4)
            self.ppi_requests.append(guid_address)
            self.r["eax"] = 0
        elif target == PLATFORM_CALL:
            need(tuple(self.load(stack + 4 * i, 4) for i in range(6)) ==
                 (PEI, PLATFORM_PPI, STACK + 0x74, STACK + 0x50, STACK + 0x70, STACK + 0x6c),
                 "platform interface argument mismatch")
            for offset, value in ((0x74, 0), (0x50, f.platform_word), (0x70, 0), (0x6c, 0)):
                self.store(STACK + offset, value, 4)
            self.r["eax"] = 0
        elif target == STAGE1_CALL:
            need(tuple(self.load(stack + 4 * i, 4) for i in range(3)) ==
                 (PEI, STAGE1_PPI, STACK + 0x40), "reservation interface argument mismatch")
            self.store(STACK + 0x40, f.reservation, 8)
            self.r["eax"] = 0
        elif target == LAYOUT_CALL:
            need(tuple(self.load(stack + 4 * i, 4) for i in range(3)) ==
                 (PEI, STACK + 0x58, STACK + 0x54), "layout interface argument mismatch")
            self.layout_input = self.load(STACK + 0x58, 4), self.load(STACK + 0x54, 4)
            self.store(STACK + 0x58, LAYOUT_BASE, 4)
            self.store(STACK + 0x54, LAYOUT_LENGTH, 4)
            self.r["eax"] = f.layout_status
        elif target == 0x09b8bcb5:
            need(self.r["ecx"] == STACK + 0x64, "wrong boot-mode output pointer")
            self.store(STACK + 0x64, f.boot_mode, 4)
            self.r["eax"] = f.boot_status
            self.boot_queries += 1
        elif target == 0x09b8bbcc:
            # Observe the requested arguments and enter the actual resource
            # descriptor constructor. Its ordinary writes are checked below.
            index = len(self.resources)
            created = not bool(f.failed_mask & (1 << index))
            self.resources.append((self.load(stack, 8), self.load(stack + 8, 8),
                                   self.r["ecx"], self.r["edx"], created))
            super().call(target)
        elif target == 0x09b8bb94:
            need((self.r["ecx"], self.r["edx"]) == (3, 0x30),
                 "unexpected resource HOB creation request")
            index = self.resource_allocations
            need(index + 1 == len(self.resources) and index < 40, "unexpected resource count")
            self.resource_allocations += 1
            if self.resources[index][-1]:
                address = HEAP + index * 0x30
                self.mem[address:address + 0x30] = struct.pack("<HHI", 3, 0x30, 0) + b"\xa5" * 40
                self.r["eax"] = address
            else:
                self.r["eax"] = 0
        elif target == INSTALL_CALL:
            need(self.load(stack, 4) == PEI, "wrong installation services pointer")
            self.install = self.load(stack + 4, 8), self.load(stack + 12, 8)
            self.r["eax"] = f.install_status
        else:
            super().call(target)

    def project(self):
        self.run_slice(PLACEMENT[1], STACK - 20)
        need(self.install is not None and self.resource_allocations == len(self.resources),
             "missing original allocation or installation request")
        expected_ppis = [0x09b8be30, 0x09b8bdf0] + ([0x09b8be10] if self.fixture.selector == 0x12 else [])
        need(self.ppi_requests == expected_ppis, "unexpected PPI order")
        need(self.boot_queries <= 1, "unexpected repeated boot-mode request")
        for index, (base, length, kind, attributes, created) in enumerate(self.resources):
            if created:
                expected = struct.pack("<HHI16sIIQQ", 3, 0x30, 0, bytes(16),
                                       kind, attributes, base, length)
                offset = HEAP + index * 0x30
                need(self.mem[offset:offset + 0x30] == expected,
                     "original resource HOB fields differ from requested arguments")
        layout = self.layout_input is not None
        layout_projection = (
            *self.layout_input, self.load(STACK + 0x58, 4), self.load(STACK + 0x54, 4),
            self.load(STACK + 0x30, 4) == LAYOUT_PPI
        ) if layout else (0, 0, 0, 0, False)
        platform_base = self.load(STACK + 0x18, 4) | self.load(STACK + 0x48, 4) << 32
        return (self.r["eax"], *self.install, platform_base, self.load(STACK + 0x4c, 4),
                self.r["ebp"], layout, *layout_projection, bool(self.boot_queries),
                tuple(self.resources))


class PlacementInput(c.Structure):
    _fields_ = [("selection", Selection), ("reservation_size", c.c_uint64),
                ("failed_resource_mask", c.c_uint64), ("platform_word", c.c_uint32),
                ("selector", c.c_uint32), ("boot_status", c.c_uint32),
                ("boot_mode", c.c_uint32), ("layout_status", c.c_uint32),
                ("layout_output_base", c.c_uint32), ("layout_output_length", c.c_uint32),
                ("install_status", c.c_uint32)]


class Resource(c.Structure):
    _fields_ = [("base", c.c_uint64), ("length", c.c_uint64),
                ("type", c.c_uint32), ("attributes", c.c_uint32), ("created", c.c_bool)]


class Result(c.Structure):
    _fields_ = [("install_base", c.c_uint64), ("install_length", c.c_uint64),
                ("platform_base", c.c_uint64), ("platform_length", c.c_uint32),
                ("budget", c.c_uint32), ("layout_input_base", c.c_uint32),
                ("layout_input_length", c.c_uint32), ("layout_output_base", c.c_uint32),
                ("layout_output_length", c.c_uint32), ("layout_requested", c.c_bool),
                ("layout_interface_retained", c.c_bool), ("boot_mode_queried", c.c_bool),
                ("resource_count", c.c_uint32), ("resources", Resource * 40)]


def call_model(select, placement, f):
    selection = Selection()
    select(c.create_string_buffer(f.map_hobs), c.byref(selection))
    need(selection.project() == f.selection, "composed original selection differs")
    inp = PlacementInput(selection, f.reservation, f.failed_mask, f.platform_word,
                         f.selector, f.boot_status, f.boot_mode, f.layout_status,
                         LAYOUT_BASE, LAYOUT_LENGTH, f.install_status)
    out = Result()
    status = placement(c.byref(inp), c.create_string_buffer(f.memory_hobs), c.byref(out))
    resources = tuple((row.base, row.length, row.type, row.attributes, row.created)
                      for row in out.resources[:out.resource_count])
    return (status, out.install_base, out.install_length, out.platform_base,
            out.platform_length, out.budget, out.layout_requested, out.layout_input_base,
            out.layout_input_length, out.layout_output_base, out.layout_output_length,
            out.layout_interface_retained, out.boot_mode_queried, resources)


def fixtures(path, image, fd):
    select_code = code_ranges(path, image, BASE, SELECT_RANGES)
    maps = (
        ((0, 0x80000000, 1),),
        ((0x100000, 0x90000000, 1), (0x100000000, 0x10000000, 1),
         (0xa0000000, 0x10000000, 2), (0xb0000000, 0x100000, 3), (0xc0000000, 0x200000, 9)),
        ((0x200000, 0x180000000, 1), (0x200000000, 0x20000000, 1)),
        ((0x100000, 0x60000000, 1), (0x70000000, 0x100000, 4),
         (0x71000000, 0x200000, 11), (0x72000000, 0x100000, 3),
         (0x73000000, 0x100000, 2)),
    )
    _, default_hobs = budget_fixtures(fd)
    budget_inputs = ((default_hobs, 0, 0), (default_hobs, 0, 0x20),
                     (default_hobs, 0x80000007, 0x20),
                     (hob_list(MEMORY_TYPE_GUID, None), 0, 0x20),
                     (hob_list(MEMORY_TYPE_GUID, struct.pack("<II", 16, 0)), 0, 0))
    cases = []
    for rows in maps:
        map_hobs = hob_list(MEMORY_MAP_GUID, map_payload(rows))
        selection = SelectionCPU(select_code, image, map_hobs).project()
        for platform_word, layout, budget, mask, install_status in product(
                (0, STATIC_PLATFORM_WORD, 0x40002, 0x40006, 0x40008),
                ((0, 0), (0x12, 0), (0x12, 0x80000007)),
                budget_inputs, (0, 0x55), (0, 0x80000009)):
            memory_hobs, boot_status, mode = budget
            selector, layout_status = layout
            cases.append(Fixture(map_hobs, selection, memory_hobs, 0x18000000,
                                 platform_word, selector, layout_status, boot_status,
                                 mode, mask, install_status))
    # Test a two-word reservation and a borrow on its final size deduction.
    map_hobs = hob_list(MEMORY_MAP_GUID, map_payload(maps[2]))
    selection = SelectionCPU(select_code, image, map_hobs).project()
    cases.append(Fixture(map_hobs, selection, default_hobs, 0x100100000, 0, 0,
                         0, 0, 0, 0, 0))
    cases.append(cases[0]._replace(failed_mask=0xffffffffffffffff))
    return cases


def verify_provider(inventory, cpu_image, llvm_library):
    path = inventory / "local-only/pe" / f"{STAGE1}.efi"
    image = pinned(path, STAGE1)
    need(cpu_image[0xef0:0xf00] == image[0x36e0:0x36f0] == PLATFORM_GUID.bytes_le and
         cpu_image[0xed0:0xee0] == LAYOUT_GUID.bytes_le, "wrong placement interface GUIDs")
    flags, guid, interface = struct.unpack_from("<III", image, 0x3748)
    need((flags, guid, interface) == (0x80000010, 0x09b1ec40, 0x09b1ec6c) and
         struct.unpack_from("<I", image, 0x370c)[0] == 0x09b1bb09,
         "wrong Stage1 platform descriptor")
    need(image[0x3620:0x3630] == CHIPSET_GUID.bytes_le, "wrong delegated service GUID")
    ranges = ((0x506, 0x511), (0x5a9, 0x608))
    result = audit(path, image, STAGE1_BASE, ranges, (
        (0x09b1ba68, "push", "0x9b1ec74"),
        (0x09b1ba6e, "call", "dword ptr [eax+0x18]"),
        (0x09b1bb25, "mov", "dword ptr [esi]", "eax"),
        (0x09b1bb27, "mov", "dword ptr [edi]", "eax"),
        (0x09b1bb29, "mov", "dword ptr [ebx]", "eax"),
        (0x09b1bb2b, "mov", "dword ptr [ebp+0x0]", "eax"),
        (0x09b1bb34, "mov", "ecx", "0x9b1eb80"),
        (0x09b1bb4c, "cmp", "dword ptr [eax]", "0x28"),
        (0x09b1bb51, "mov", "eax", "dword ptr [eax+0x24]"),
        (0x09b1bb5c, "call", "eax"),
        (0x09b1bb64, "xor", "eax", "eax"),
    ))
    if llvm_library is not None:
        check_llvm(code_ranges(path, image, STAGE1_BASE, ranges), image, llvm_library, STAGE1_BASE)
    chipset_path = inventory / "local-only/pe" / f"{CHIPSET_IMAGE}.efi"
    chipset = pinned(chipset_path, CHIPSET_IMAGE)
    need(chipset[0x4f90:0x4fa0] == CHIPSET_GUID.bytes_le, "wrong chipset interface GUID")
    chipset_ranges = ((0x591, 0x5f1), (0x634, 0x63b), (0x112c, 0x1139),
                      (0x1e90, 0x1eb3))
    chipset_result = audit(chipset_path, chipset, CHIPSET_BASE, chipset_ranges, (
        (0x09b853d1, "mov", "dword ptr [esi]", "0x80000010"),
        (0x09b853d7, "lea", "eax", "[esi+0xc]"),
        (0x09b853dd, "mov", "ecx", "0x9b89dd0"),
        (0x09b853e5, "mov", "dword ptr [eax]", "0x30"),
        (0x09b85423, "mov", "dword ptr [esi+0x30]", "0x9b85f6c"),
        (0x09b85476, "call", "0x9b86cd0"),
        (0x09b86cec, "call", "dword ptr [edx+0x18]"),
        (0x09b85f6c, "mov", "eax", "dword ptr [esp+0x8]"),
        (0x09b85f70, "or", "dword ptr [eax]", hex(STATIC_PLATFORM_WORD)),
        (0x09b85f78, "ret"),
    ))
    if llvm_library is not None:
        check_llvm(code_ranges(chipset_path, chipset, CHIPSET_BASE, chipset_ranges),
                   chipset, llvm_library, CHIPSET_BASE)
    return {"provider_sha256": STAGE1, "platform_guid": str(PLATFORM_GUID),
            "layout_guid": str(LAYOUT_GUID), "delegated_guid": str(CHIPSET_GUID),
            "descriptor_offset": 0x3748, "callback_rva": 0x5a9, **result,
            "chipset": {"sha256": CHIPSET_IMAGE, "callback_rva": 0x112c,
                        "platform_word_when_delegated_from_zero": STATIC_PLATFORM_WORD,
                        "derived_size_bytes": (STATIC_PLATFORM_WORD & 0xfffe) << 17,
                        **chipset_result}}


def compare(inventory, fd, llvm_library):
    path = inventory / "local-only/pe" / f"{IMAGE}.efi"
    image = pinned(path, IMAGE)
    code = code_ranges(path, image, BASE, RANGES)
    if llvm_library is not None:
        check_llvm(code, image, llvm_library, BASE)
    cases = fixtures(path, image, fd)
    originals, seen = [], set()
    for f in cases:
        cpu = PlacementCPU(code, image, f)
        originals.append(cpu.project())
        seen.update(cpu.visited)
    digest = hashlib.sha256()
    with tempfile.TemporaryDirectory(prefix="pei-placement-") as tmp:
        for optimization in ("-O0", "-O2"):
            library = Path(tmp) / f"placement-{optimization}.so"
            sources = ("models/pei_memory_placement.c", "models/pei_memory_selection.c",
                       "recovered/pei_helpers.c", "recovered/guid_equal.c")
            subprocess.run(["gcc", optimization, "-std=c11", "-Wall", "-Wextra", "-Werror",
                            "-Wconversion", "-pedantic", "-fsanitize=undefined",
                            "-fno-sanitize-recover=all", "-fPIC", "-shared",
                            "-include", str(ROOT / "include/recovered.h"),
                            "-I", str(ROOT / "include"), *[str(ROOT / source) for source in sources],
                            "-o", str(library)], check=True)
            lib = c.CDLL(str(library))
            select = lib.pei_memory_select_model
            select.argtypes = [c.c_void_p, c.POINTER(Selection)]
            select.restype = None
            placement = lib.pei_memory_placement_model
            placement.argtypes = [c.POINTER(PlacementInput), c.c_void_p, c.POINTER(Result)]
            placement.restype = c.c_uint32
            for f, original in zip(cases, originals):
                actual = call_model(select, placement, f)
                need(actual == original, f"placement differs: {actual!r} != {original!r}")
                digest.update(repr(actual).encode())
    return {"image_sha256": IMAGE,
            "ranges": [[a, b, hashlib.sha256(image[a:b]).hexdigest()] for a, b in RANGES],
            "instruction_boundaries_crosschecked": len(code),
            "instruction_starts_visited": len(seen),
            "unvisited_rvas": sorted(pc - BASE for pc in code.keys() - seen),
            "cases_per_build": len(cases), "builds": ["-O0", "-O2"],
            "resource_requests_per_build": sum(len(result[-1]) for result in originals),
            "resource_hobs_created_per_build": sum(row[-1] for result in originals for row in result[-1]),
            "projection_sha256": digest.hexdigest(),
            "provider": verify_provider(inventory, image, llvm_library),
            "scope": "Synthetic valid PPI responses, selection and memory-type HOBs, resource HOB writes to ordinary fixture memory and recorded installation arguments."}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("inventory", type=Path)
    p.add_argument("fd", type=Path)
    p.add_argument("--llvm-library", type=Path)
    args = p.parse_args()
    print(json.dumps(compare(args.inventory, args.fd.read_bytes(), args.llvm_library), indent=2))


if __name__ == "__main__":
    main()
