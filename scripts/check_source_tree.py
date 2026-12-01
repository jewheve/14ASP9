#!/usr/bin/env python3
"""Offline host build, provenance audit, and common 8051 helper differential check.

No vendor executable is launched. The only interpreted original code is a
hash-pinned, bounded 12-byte CODE-memory read helper; no hardware is accessed.
"""
import argparse
import collections
import ctypes as c
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from check_recovery_claims import validate as validate_claims

ROOT = Path(__file__).resolve().parents[1]
FD = "5fc3f0eab82755b04b6cf98398281c72f21c7af83a5430666e925e3201a88dff"
EC = "b9145f23558549d16489fce4279b498d5f45049539584c6d8f117a2f1e638a5c"
HELPER = "7547c266b7edb42a915bcde03fe307df13b3a6355c0c3804fae93acb555b1bc1"
START, END = 0x6f91, 0x6f9d


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def blob(data):
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()


def pinned(path, expected):
    data = path.read_bytes()
    need(sha(data) == expected, f"SHA-256 mismatch: {path.name}")
    return data


def command(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True, timeout=120).stdout


def registry_check(registry, inventory, image):
    sources = registry["source_files"]
    records = registry["records"]
    actual = {str(p.relative_to(ROOT)) for d in ("recovered", "src", "models")
              for p in (ROOT / d).rglob("*.c")}
    need(actual == set(sources), "unregistered or missing C source")
    for name, expected in sources.items():
        need(blob((ROOT / name).read_bytes()) == expected, f"source blob mismatch: {name}")
    headers = registry["header_files"]
    actual_headers = {str(p.relative_to(ROOT)) for p in (ROOT / "include").rglob("*.h")}
    need(actual_headers == set(headers), "unregistered or missing header")
    for name, expected in headers.items():
        need(blob((ROOT / name).read_bytes()) == expected, f"header blob mismatch: {name}")
    symbols = [r["symbol"] for r in records]
    need(len(set(symbols)) == len(symbols), "duplicate symbol")
    need(set(r["source"] for r in records) == set(sources), "unregistered source")
    originals = {}
    for r in records:
        h, coord = r["original_sha256"], r["coordinate"]
        key = (h, coord)
        if key not in originals:
            if coord == "pe-file-offset":
                originals[key] = pinned(inventory / "local-only/pe" / (h + ".efi"), h)
            elif coord == "aml-table-offset":
                originals[key] = pinned(inventory / "local-only/aml" / (h + ".aml"), h)
            elif coord in ("ec-common-code", "ec-bank1-code"):
                need(h == EC, "wrong EC identity")
                originals[key] = image[:0x8000] if coord == "ec-common-code" else image[:0x8000] + image[0x10000:0x18000]
            else:
                raise ValueError("unknown coordinate")
        data = originals[key]
        for a, z in r["ranges"]:
            need(0 <= a < z <= len(data), "invalid original evidence range")
        if r["kind"] == "whole_helper":
            need(bool(r["ranges"]), "whole helper without original range")
        actual_hashes = [sha(data[a:z]) for a, z in r["ranges"]]
        need(r.get("range_sha256s") == actual_hashes, f"original range hash mismatch: {r['symbol']}")
        if "range_sha256" in r:
            need([r["range_sha256"]] == actual_hashes, "legacy range hash mismatch")
        if "entry" in r:
            need(0 <= r["entry"] < len(data), "invalid entry")
        need(bool(r["scope"]), "missing scope")
    return sorted(symbols), len(originals)


class Pointer(c.Structure):
    _fields_ = [("tag", c.c_uint8), ("high", c.c_uint8), ("low", c.c_uint8)]


def execute_original(code, dptr):
    """Small 8051 interpreter; only CLR A, MOVC, MOV Rn,A, MOV A,#imm, RET."""
    pc, acc = START, 0x55
    registers = [0xaa] * 8
    steps = 0
    while START <= pc < END and steps < 12:
        op = code[pc]
        pc += 1
        steps += 1
        if op == 0xe4:
            acc = 0
        elif op == 0x93:
            acc = code[(dptr + acc) & 0xffff]
        elif 0xf8 <= op <= 0xff:
            registers[op & 7] = acc
        elif op == 0x74:
            acc = code[pc]
            pc += 1
        elif op == 0x22:
            need(pc == END and steps == 10, "unexpected return boundary")
            return registers[3], registers[2], registers[1], acc
        else:
            raise ValueError(f"unsupported opcode {op:#x}")
    raise ValueError("helper did not return")


def compare_helper(library, views):
    fn = c.CDLL(str(library)).ec_code_pointer_load
    fn.argtypes = [c.POINTER(c.c_uint8), c.c_uint16]
    fn.restype = Pointer
    count = 0
    for code in views:
        need(sha(code[START:END]) == HELPER, "wrong original helper")
        data = (c.c_uint8 * 65536).from_buffer_copy(code)
        for dptr in range(65536):
            expected = execute_original(code, dptr)
            p = fn(data, dptr)
            need((p.tag, p.high, p.low, p.low) == expected, f"pointer result mismatch at {dptr:#x}")
            count += 1
        need(bytes(data) == code, "CODE buffer modified")
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("fd", type=Path)
    args = parser.parse_args()
    fd = pinned(args.fd, FD)
    image = fd[0x268370:0x288370]
    need(sha(image) == EC, "wrong EC image")
    views = [image[:0x8000] + image[a:a + 0x8000] for a in (0x8000, 0x10000, 0x18000)]
    validate_claims(ROOT)
    registry = json.loads((ROOT / "evidence/functions.json").read_text())
    symbols, original_views = registry_check(registry, args.inventory, image)
    sources = [str(ROOT / name) for name in sorted(registry["source_files"])]
    builds = {}
    with tempfile.TemporaryDirectory(prefix="recovery-build-") as tmp:
        for label, flags in (("O2", ["-O2"]), ("UBSan", ["-O0", "-fsanitize=undefined", "-fno-sanitize-recover=all"])):
            library = Path(tmp) / (label + ".so")
            command("cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wstrict-prototypes", "-Wmissing-prototypes",
                    "-shared", "-fPIC", "-Wl,--no-undefined", "-I", str(ROOT / "include"),
                    "-include", str(ROOT / "include/recovered.h"), *flags, *sources, "-o", str(library))
            exported = sorted(row.split()[-1] for row in command("nm", "-D", "--defined-only", str(library)).splitlines() if row.split()[-2] == "T")
            need(exported == symbols, "compiled function registry differs from exports")
            builds[label] = {"linked_exports": len(exported), "ec_pointer_cases": compare_helper(library, views)}
    print(json.dumps({
        "fd_sha256": FD, "ec_sha256": EC, "helper_sha256": HELPER,
        "bank_view_sha256": [sha(v) for v in views],
        "source_files": len(sources),
        "registered_headers": len(registry["header_files"]), "registered_exports": len(symbols),
        "original_coordinate_views": original_views,
        "original_range_hashes_checked": sum(len(r["ranges"]) for r in registry["records"]),
        "records_without_original_ranges": sum(not r["ranges"] for r in registry["records"]),
        "statuses": dict(collections.Counter(r["status"] for r in registry["records"])),
        "compiler": command("cc", "--version").splitlines()[0],
        "builds": builds,
        "scope": "host-side models link and exports match registry; original EC helper read outputs only, fixed bank views; other historical tests not rerun by this script"
    }, indent=2))


if __name__ == "__main__":
    main()
