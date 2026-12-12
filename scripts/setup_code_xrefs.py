#!/usr/bin/env python3
"""Locate selected setup GUID, variable-name, and package references in known PEs."""

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import ctypes as c
from pathlib import Path
import re
import subprocess
from uuid import UUID

from dependency_xrefs import locate, rva_to_file
from prepare_inventory import checked
from setup_ifr_map import read, sha, write

PROTOCOLS = {
    "HiiDatabase": "ef9fc172-a1b2-4693-b327-6d32fc416042",
    "HiiString": "0fd96974-23aa-4cdc-b9cb-98d17750322a",
    "HiiConfigAccess": "330d4706-f2a0-4e4f-a369-b66fa8d54385",
    "HiiConfigRouting": "587e72d7-cc50-4f79-8209-ca291fc1a10f",
    "HiiPackageList": "6a1ee763-d47a-43b4-aabe-ef1de2ab56fc",
    "FormBrowser2": "b9d4c360-bcfb-4f9b-9298-53c136982258",
    "LoadFile": "56ec3091-954c-11d2-8e3f-00a0c969723b",
    "LoadFile2": "4006c0c1-fcb3-403e-996d-4a6c8724e06d",
    "ReadyToBoot": "7ce88fb3-4bd7-4679-87a8-a8d8dee50d2b",
    "EndOfDxe": "02ce967a-dd7e-4ffc-9ee7-810cf0470880",
    "DriverHealth": "2a534210-9280-41d8-ae79-cada01a2b127",
    "SimpleTextInputEx": "dd9e7534-7762-4698-8c14-f58517a625aa",
    "PeiReadOnlyVariable2": "2ab86ef5-ecb5-4134-b556-3854ca1fe1b4",
    "SmmVariable": "ed32d533-99e6-4209-9cc0-2d72cdd998a7",
}
NAMES = [
    "CrbItem", "MfgMode", "ManufacturingMode", "Manufacturing", "EngineeringMode",
    "FactoryMode", "ServiceMode", "OsIndications", "OsIndicationsSupported", "BootOrder",
    "BootNext", "BootCurrent", "PlatformLang", "AodSetup", "AodSetupData",
    "SetupUtilityApp", "LoadFile", "SendForm", "AMD PMF Feature", "Fan Table Index",
    "Platform Thermal Throttle Limit", "Thermal Control", "TjMax", "SmartShift", "STAPM",
    "Lenovo", "CpmPmfConfig", "AmdCpmPmfSetup", "AmdCpmPmfBoard",
]
SCAN_CODE = re.compile(r"^\s*([\da-f]+):\s+((?:[\da-f]{2}\s+)+)\s*(.*)$")
RIP = re.compile(r"\brip\s*([+-])\s*0x([\da-f]+)\b")
VA32 = re.compile(r"\b0x([\da-f]{6,8})\b")


def targets(database):
    patterns = defaultdict(list)

    def add_guid(text, symbol):
        if UUID(text).int:
            patterns[UUID(text).bytes_le].append(symbol)

    for name, value in PROTOCOLS.items():
        add_guid(value, f"protocol:{name}")
    for row in read(database / "formsets.json"):
        add_guid(row["guid"], row["id"])
        for value in row["class_guids"]:
            add_guid(value, f"class:{value}")
    names = set(NAMES)
    for row in read(database / "varstores.json"):
        add_guid(row["guid"], row["id"])
        if row.get("name") and len(row["name"]) >= 4:
            names.add(row["name"])
    for name in sorted(names):
        patterns[name.encode("utf-16le") + b"\0\0"].append(f"utf16:{name}")
        if len(name) >= 5:
            patterns[name.encode("ascii") + b"\0"].append(f"ascii:{name}")
    return patterns


def objdump_refs(module, path, binary, available):
    proc = subprocess.run(["objdump", "-dw", "-Mintel", str(path)], check=True, capture_output=True,
                          text=True, timeout=90, encoding="utf-8", errors="replace")
    refs = defaultdict(list)
    base = module["image_base"]
    x64 = module["machine"] == 0x8664
    for line in proc.stdout.splitlines():
        if not (match := SCAN_CODE.match(line)):
            continue
        pc, byte_text, asm = match.groups()
        pc = int(pc, 16) - base
        rip = RIP.search(asm.partition("#")[0]) if x64 else None
        if x64 and not rip:
            continue
        raw = bytes.fromhex(byte_text)
        end = pc + len(raw)
        if rip:
            displacement = int(rip[2], 16)
            if rip[1] == "-":
                displacement = -displacement
            elif displacement >= 1 << 63:
                # GNU Intel syntax can print a negative disp32 as a sign-extended
                # 64-bit unsigned hexadecimal number, even after a plus sign.
                displacement -= 1 << 64
            if not -(1 << 31) <= displacement < (1 << 31):
                raise ValueError(f"invalid RIP displacement in {module['id']} at {pc:x}")
            options = [(end + displacement, "rip_relative")]
        else:
            options = [(int(value, 16) - base, "ia32_preferred_va_operand")
                       for value in set(VA32.findall(asm.partition("#")[0]))]
        for target, kind in options:
            if target not in available:
                continue
            position = rva_to_file(module, pc, len(raw))
            if position is None or binary[position:position + len(raw)] != raw:
                raise ValueError(f"objdump byte mapping differs in {module['id']} at {pc:x}")
            refs[target].append([pc, end, kind])
    return refs


class LengthChecker:
    """Check GNU-selected instruction starts with the independent LLVM x86 decoder."""

    def __init__(self, library):
        self.lib = c.CDLL(str(library))
        for part in ("TargetInfo", "Target", "TargetMC", "Disassembler"):
            getattr(self.lib, f"LLVMInitializeX86{part}")()
        self.lib.LLVMCreateDisasm.argtypes = [c.c_char_p, c.c_void_p, c.c_int, c.c_void_p, c.c_void_p]
        self.lib.LLVMCreateDisasm.restype = c.c_void_p
        self.lib.LLVMDisasmInstruction.argtypes = [
            c.c_void_p, c.c_void_p, c.c_uint64, c.c_uint64, c.c_char_p, c.c_size_t]
        self.lib.LLVMDisasmInstruction.restype = c.c_size_t
        self.lib.LLVMDisasmDispose.argtypes = [c.c_void_p]
        self.lib.LLVMDisasmDispose.restype = None

    def decode_window(self, machine, code, address):
        """Decode a complete, contiguous slice from its first byte, without GNU hints."""
        triples = {0x8664: b"x86_64-unknown-none", 0x14c: b"i386-unknown-none"}
        if machine not in triples or not code or address < 0:
            raise ValueError("invalid LLVM instruction window")
        ctx = self.lib.LLVMCreateDisasm(triples[machine], None, 0, None, None)
        if not ctx:
            raise ValueError("LLVM x86 disassembler unavailable")
        rows, pos = {}, 0
        result = c.create_string_buffer(256)
        try:
            while pos < len(code):
                chunk = code[pos:pos + 15]
                pc = address + pos
                width = self.lib.LLVMDisasmInstruction(
                    ctx, c.create_string_buffer(chunk), len(chunk), pc, result, len(result))
                if not 0 < width <= len(chunk):
                    raise ValueError(f"LLVM decode failed at {pc:#x}")
                rows[pc] = (chunk[:width], result.value.decode("ascii").strip().lower())
                pos += width
        finally:
            self.lib.LLVMDisasmDispose(ctx)
        return rows

    def widths(self, module, binary, ranges):
        triple = b"x86_64-unknown-none" if module["machine"] == 0x8664 else b"i386-unknown-none"
        ctx = self.lib.LLVMCreateDisasm(triple, None, 0, None, None)
        if not ctx:
            raise ValueError("LLVM x86 disassembler unavailable")
        widths, result = {}, c.create_string_buffer(256)
        try:
            for pc, end in sorted(set(ranges)):
                position = rva_to_file(module, pc, end - pc)
                raw = binary[position:position + 15]
                widths[pc, end] = self.lib.LLVMDisasmInstruction(
                    ctx, c.create_string_buffer(raw), len(raw), pc, result, len(result))
        finally:
            self.lib.LLVMDisasmDispose(ctx)
        return widths


def scan_module(module, root, patterns, packages):
    path = root / "inventory/local-only/pe" / (module["sha256"] + ".efi")
    binary = checked(path.read_bytes(), module["sha256"])
    found = defaultdict(set)
    for pattern, labels in patterns.items():
        offset = binary.find(pattern)
        while offset >= 0:
            found[offset, len(pattern)].update(labels)
            offset = binary.find(pattern, offset + 1)
    for pkg in packages:
        # The in-image generated package convention often adds a 32-bit length prefix.
        for delta in (0, -4):
            offset = pkg["pe_offset"] + delta
            if delta and (offset < 0 or int.from_bytes(binary[offset:offset + 4], "little") != pkg["length"] + 4):
                continue
            found[offset, 4].add(f"{pkg['id']}{':length_prefix' if delta else ''}")
            if delta == 0 and offset + pkg["length"] <= len(binary):
                checked(binary[offset:offset + pkg["length"]], pkg["sha256"])
    rows = []
    for (offset, width), labels in sorted(found.items()):
        _, rva, executable = locate(module, offset, width)
        rows.append(dict(id=f"XR:{module['id']}:{offset:x}:{width:x}", module=module["id"],
                         pe_offset=offset, rva=rva, length=width, labels=sorted(labels),
                         executable_section=executable))
    available = {row["rva"] for row in rows if row["rva"] is not None}
    refs = objdump_refs(module, path, binary, available) if available else {}
    for row in rows:
        row["instructions"] = refs.get(row["rva"], [])
    return module, rows


def index(work, database, library):
    modules = read(database / "modules.json")
    packages = defaultdict(list)
    for pkg in read(database / "packages.json"):
        if pkg.get("module") and "error" not in pkg:
            packages[pkg["module"]].append(pkg)
    patterns = targets(database)
    checker = LengthChecker(library)
    totals = dict(images=len(modules), images_with_hits=0, occurrences=0,
                  images_with_instruction_hits=0, unique_instruction_ranges=0, llvm_agrees=0)
    disagreements, results = [], []

    def worker(module):
        return scan_module(module, work, patterns, packages[module["id"]])

    with ThreadPoolExecutor(max_workers=4) as pool:
        for module, rows in pool.map(worker, modules):
            ranges = {(start, end) for row in rows for start, end, _ in row["instructions"]}
            totals["images_with_hits"] += bool(rows)
            totals["images_with_instruction_hits"] += bool(ranges)
            totals["unique_instruction_ranges"] += len(ranges)
            if ranges:
                path = work / "inventory/local-only/pe" / (module["sha256"] + ".efi")
                widths = checker.widths(module, checked(path.read_bytes(), module["sha256"]), ranges)
                for (start, end), width in widths.items():
                    if width != end - start:
                        disagreements.append(dict(module=module["id"], range=[start, end], llvm_width=width))
                    else:
                        totals["llvm_agrees"] += 1
            results.extend(rows)
    totals["occurrences"] = len(results)
    write(database / "xrefs.json", results)
    write(database / "xref-summary.json", {
        "counts": totals, "llvm_sha256": sha(library.read_bytes()), "disagreements": disagreements,
        "protocol_guids": PROTOCOLS,
        "scope": "All known PE images searched for selected exact bytes, then mapped operands from GNU "
                 "linear disassembly where a match exists. LLVM checks lengths at the same starts. "
                 "An operand can occur in dead code, embedded data, or unrelated IA-32 immediates. "
                 "No interprocedural propagation or run-time reachability is implied.",
    })
    print(totals)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("database", type=Path)
    parser.add_argument("llvm_library", type=Path)
    args = parser.parse_args()
    index(args.work, args.database, args.llvm_library)


if __name__ == "__main__":
    main()
