#!/usr/bin/env python3
"""Compare the APOB handoff model with a bounded original IA-32 slice."""

import argparse
import ctypes as c
import hashlib
from itertools import product
import json
from pathlib import Path
import random
import subprocess
import tempfile

from verify_pmf7 import pinned
from verify_rea_apob import APOB_HOB, BASE, ENTRY, EXIT, SOC, WRITER
from verify_spd_cache_read import CacheCPU, code_ranges, need, STACK


ROOT = Path(__file__).resolve().parents[1]
SIGNATURE = 0x424f5041
MASK = 0xffffffff
GUID_VA = 0x09bd9a60
PAYLOAD = 0x3000


class Handoff(c.Structure):
    _fields_ = [("address", c.c_uint64), ("size", c.c_uint32),
                ("allocation_size", c.c_uint32), ("diagnostic", c.c_uint32),
                ("request_guid_hob", c.c_bool), ("copy_guid_payload", c.c_bool),
                ("request_allocation_hob", c.c_bool)]

    def snapshot(self):
        return tuple(getattr(self, field) for field, _ in self._fields_)


class ApobCPU(CacheCPU):
    def __init__(self, code, image, found, address, signature, size, allocation, copy_status):
        super().__init__(code, image, (0,), None, 0)
        self.pc = ENTRY
        self.r.update(ebx=0, ebp=0x80000000)
        self.address = address
        self.header = signature.to_bytes(4, "little") + bytes(4) + size.to_bytes(4, "little")
        self.found = found
        self.allocation = allocation
        self.copy_status = copy_status
        self.trace = []
        self.mem[STACK + 0x28:STACK + 0x38] = b"\xa5" * 16

    def load(self, address, size):
        offset = address - (self.address & MASK)
        if 0 <= offset <= len(self.header) - size:
            need(self.found and (offset, size) in ((0, 4), (8, 4)), "unexpected APOB read")
            return int.from_bytes(self.header[offset:offset + size], "little")
        return super().load(address, size)

    def step(self):
        end, op, args = self.code[self.pc]
        if op == "neg":
            self.visited.add(self.pc)
            value = self.read(args[0])
            self.cmp(0, value, 32)
            self.write(args[0], -value)
            self.pc = end
        elif op == "sbb":
            self.visited.add(self.pc)
            left, right = (self.read(arg) for arg in args)
            self.write(args[0], left - right - self.c)
            self.pc = end  # Flags are dead before the following AND.
        else:
            super().step()

    def call(self, target):
        stack = self.r["esp"]
        ecx, edx = self.r["ecx"], self.r["edx"]
        if target == 0x09bd5c8f:
            need((ecx & 0xff, edx & 0xff) == (0x61, 0xff), "wrong directory selector")
            need(tuple(self.load(stack + offset, 4) for offset in (4, 8, 12, 16)) ==
                 (STACK + 0x14, STACK + 0x20, STACK + 0x10, STACK + 0x18), "wrong lookup outputs")
            if self.found:
                self.store(STACK + 0x18, self.address, 8)
            self.write("al", int(self.found))
            self.trace.append(("lookup",))
        elif target == 0x09bd614a:
            self.trace.append(("diagnostic", ecx))
        elif target == 0x09bd1766:
            need((ecx, edx) == (GUID_VA, 4096) and self.image[GUID_VA - BASE:GUID_VA - BASE + 16] ==
                 APOB_HOB.bytes_le, "wrong GUID HOB request")
            self.r["eax"] = PAYLOAD if self.allocation else 0
            self.trace.append(("guid",))
        elif target == 0x09bd1676:
            need((ecx, edx, self.load(stack, 4)) == (PAYLOAD, STACK + 0x28, 4096),
                 "wrong GUID payload copy")
            need(self.load(edx, 1) == 1 and self.load(edx + 1, 3) == 0xa5a5a5,
                 "unexpected support byte or adjacent write")
            self.trace.append(("copy", self.load(edx + 8, 8), self.load(edx + 4, 4)))
            self.r["eax"] = self.copy_status
        elif target == 0x09bd1798:
            need(self.load(stack + 12, 4) == 0, "wrong high allocation length word")
            self.trace.append(("allocate", self.load(stack, 8), self.load(stack + 8, 4)))
        else:
            need(target == 0x09bd6169, "unexpected call target")

    def project(self):
        for _ in range(120):
            if self.pc == EXIT:
                break
            self.step()
        need(self.pc == EXIT and self.r["esp"] == STACK, "slice did not restore its stack")
        diagnostic = 0
        guid = copied = allocated = False
        address = size = length = 0
        need(self.trace and self.trace[0] == ("lookup",), "lookup never ran")
        for event, *args in self.trace[1:]:
            if event == "diagnostic":
                need(not diagnostic and not guid, "out of order diagnostic")
                diagnostic, = args
            elif event == "guid":
                need(not diagnostic and not guid, "out of order GUID allocation")
                guid = True
                address, size = self.load(STACK + 0x30, 8), self.load(STACK + 0x2c, 4)
            elif event == "copy":
                need(guid and not copied and not allocated and args == [address, size],
                     "out of order or inconsistent GUID copy")
                copied = True
            elif event == "allocate":
                need(guid and not allocated and args[0] == address, "out of order memory allocation")
                allocated = True
                length = args[1]
        return address, size, length, diagnostic, guid, copied, allocated


def compare(path):
    image = pinned(path, SOC)
    code = code_ranges(path, image, BASE, (WRITER,))
    boundaries = (0, 1, 4095, 4096, 4097, 0x80000000, 0xfffff000, 0xfffff001, MASK - 1, MASK)
    rng = random.Random(30)
    sizes = (*boundaries, *(rng.getrandbits(32) for _ in range(128)))
    addresses = (0x09f00000, 0xfedcba9809f00000, 0xfffffff0)
    fixtures = list(product((False, True), addresses, (SIGNATURE, SIGNATURE ^ 0x100),
                            sizes, (False, True), (0, PAYLOAD)))
    visited = set()
    output = hashlib.sha256()
    with tempfile.TemporaryDirectory(prefix="apob-model-") as tmp:
        for optimization in ("-O0", "-O2"):
            library = Path(tmp) / f"apob{optimization}.so"
            subprocess.run(["gcc", optimization, "-std=c11", "-Wall", "-Wextra", "-Werror",
                            "-Wconversion", "-pedantic", "-fsanitize=undefined",
                            "-fno-sanitize-recover=undefined", "-fPIC", "-shared",
                            "-I", str(ROOT / "include"), str(ROOT / "models/apob_hob.c"),
                            "-o", str(library)], check=True)
            model = c.CDLL(str(library)).apob_hob_model
            model.argtypes = [c.c_bool, c.c_uint64, c.c_uint32, c.c_uint32, c.c_bool]
            model.restype = Handoff
            for fixture in fixtures:
                cpu = ApobCPU(code, image, *fixture)
                original = cpu.project()
                actual = model(*fixture[:-1]).snapshot()
                need(original == actual, f"APOB projection differs: {fixture!r}")
                visited.update(cpu.visited)
                output.update(repr((fixture, original)).encode())
    need(visited == code.keys(), "unvisited original instruction boundaries")
    return {"image_sha256": SOC, "range": WRITER, "builds": ["-O0", "-O2"],
            "cases_per_build": len(fixtures), "original_instruction_starts": len(visited),
            "fixture_projection_sha256": output.hexdigest(),
            "scope": "Stable synthetic APOB header with mocked lookup, logging, GUID HOB, copy, and allocation services."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    args = parser.parse_args()
    print(json.dumps(compare(args.inventory / "local-only/pe" / f"{SOC}.efi"), indent=2))


if __name__ == "__main__":
    main()
