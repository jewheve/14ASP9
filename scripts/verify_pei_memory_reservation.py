#!/usr/bin/env python3
"""Verify where the Stage1 PEI memory reservation inputs and outputs come from."""

import argparse
import json
from pathlib import Path
import struct
import uuid

from pcd_inventory import amd_stream, parse
from verify_pmf7 import pinned
from verify_spd_cache_read import code_ranges, need, sha
from verify_spd_read_request import CPU_MEM, CPU_MEM_PPI_GUID, MAIN_STREAM, STAGE1


STAGE1_BASE = 0x09b1b560
CPU_BASE = 0x09b8af40
MEMORY_MAP_PE = "2fa53333a2fb5166d85a12513425e9c3a3bc6594a471accdb85a315d081a7f04"
MEMORY_MAP_BASE = 0x09c0edc0
MEMORY_MAP_GUID = uuid.UUID("1bce3d14-a5fe-4a0b-9a8d-69ca5d9838d3")
MEMORY_TYPE_GUID = uuid.UUID("4c19049f-4137-4dd3-9c10-8b97a83ffdfa")
VARIABLE_PPI_GUID = uuid.UUID("2ab86ef5-ecb5-4134-b556-3854ca1fe1b4")
PCD_PPI_GUID = uuid.UUID("01f34d25-4de2-23ad-3ff3-36353ff323f1")
DEFAULT_NAMESPACE = "c51f1883-df00-4f6a-08a0-369f6098fdaf"
CPUID_NAMESPACE = "a1aff049-fdeb-442a-b320-13ab4cb72bbc"
DEFAULT_TOKEN = 0x20000031
CPUID_TOKEN = 0x1005e
STAGE1_RANGES = ((0x608, 0x7e3), (0xcc5, 0xd03), (0x15f5, 0x1642),
                 (0x2456, 0x2472), (0x24df, 0x2506))
CPU_RANGES = ((0x365, 0x378), (0x3fa, 0x406), (0x43d, 0x440),
              (0x644, 0x6eb), (0x967, 0x988))
MEMORY_MAP_RANGES = ((0xa6f, 0xa90), (0xc0c, 0xc72))


def anchors(path, data, base, ranges, expected):
    code = code_ranges(path, data, base, ranges)
    need(all(not op.startswith(".") and op != "(bad)" for _, op, _ in code.values()),
         "incomplete or invalid instruction in audited range")
    for offset, op, *args in expected:
        need(code[base + offset][1:] == (op, tuple(args)),
             f"instruction differs at RVA {offset:#x}")
    return {"instruction_boundaries_checked": len(code),
            "ranges": [[start, end, sha(data[start:end])] for start, end in ranges]}


def token(index, namespace, number):
    matches = [row for row in index["mappings"]
               if row["external_token"] == number and
               index["guid_table"][row["guid_index"]] == namespace]
    need(len(matches) == 1, f"PCD mapping is not unique: {number:#x}")
    mapping = matches[0]
    return index["descriptors"][mapping["local_token"] - 1]


def pcd_defaults(database):
    index = parse(database)
    table = token(index, DEFAULT_NAMESPACE, DEFAULT_TOKEN)
    flag = token(index, CPUID_NAMESPACE, CPUID_TOKEN)
    need(table["storage"] == "STRING" and table["datum_type"] == "POINTER" and
         flag["datum_type"] == "BOOL" and flag["state"] == "initialized",
         "memory PCD types differ")

    offsets = index["table_offsets"]
    # The observed v7 databases have two UINT16 size entries per pointer token.
    pointer_index = sum(d["datum_type"] == "POINTER"
                        for d in index["descriptors"][:table["local_token"] - 1])
    size_offset = offsets["sizes"] + pointer_index * 4
    need(0 <= size_offset <= len(database) - 4, "PCD size pair out of bounds")
    maximum, length = struct.unpack_from("<HH", database, size_offset)
    string_index, = struct.unpack_from("<I", database, table["offset"])
    start = offsets["strings"] + string_index
    need(length == maximum == 80 and start + length <= offsets["sizes"],
         "unexpected default table length or bounds")
    rows = list(struct.iter_unpack("<II", database[start:start + length]))
    need(all(kind < 16 and pages < 0x80000000 for kind, pages in rows),
         "unexpected default record or terminator")
    need(database[flag["offset"]] == 1, "unexpected static CPUID gate")
    return {
        "database_sha256": index["sha256"], "local_token": table["local_token"],
        "size_pair_offset": size_offset, "table_offset": start,
        "table_length": length, "table_sha256": sha(database[start:start + length]),
        "records": len(rows), "pages": sum(pages for _, pages in rows),
        "contains_terminator": False, "static_cpuid_gate": database[flag["offset"]],
    }


def verify(inventory, fd):
    pe = inventory / "local-only/pe"
    stage1_path = pe / f"{STAGE1}.efi"
    cpu_path = pe / f"{CPU_MEM}.efi"
    map_path = pe / f"{MEMORY_MAP_PE}.efi"
    stage1 = pinned(stage1_path, STAGE1)
    cpu = pinned(cpu_path, CPU_MEM)
    memory_map = pinned(map_path, MEMORY_MAP_PE)
    need(stage1[0x3550:0x3560] == cpu[0xeb0:0xec0] == CPU_MEM_PPI_GUID and
         struct.unpack_from("<I", stage1, 0x375c)[0] == STAGE1_BASE + 0x69c,
         "memory-install PPI link differs")
    need(stage1[0x34a0:0x34b0] == cpu[0xe60:0xe70] == MEMORY_TYPE_GUID.bytes_le and
         stage1[0x34d0:0x34e0] == VARIABLE_PPI_GUID.bytes_le and
         stage1[0x34c0:0x34d0] == PCD_PPI_GUID.bytes_le and
         stage1[0x35e0:0x35f0] == uuid.UUID(CPUID_NAMESPACE).bytes_le and
         stage1[0x3600:0x3610] == uuid.UUID(DEFAULT_NAMESPACE).bytes_le and
         stage1[0x3888:0x38b4] == ("MemoryTypeInformation\0").encode("utf-16-le"),
         "variable or PCD identity differs")
    need(memory_map[0x1150:0x1160] == cpu[0xea0:0xeb0] == MEMORY_MAP_GUID.bytes_le,
         "AMD memory-map HOB link differs")

    producer = anchors(map_path, memory_map, MEMORY_MAP_BASE, MEMORY_MAP_RANGES, (
        (0xa6f, "mov", "ecx", "0x9c0ff10"), (0xa78, "call", "0x9c0fa03"),
        (0xa88, "call", "0x9c0fe2d"), (0xc27, "push", "0x4"),
        (0xc2f, "call", "dword ptr [ecx+0x34]"), (0xc44, "add", "edx", "0x18"),
        (0xc5b, "mov", "dword ptr [edx+0x8]", "eax"),
        (0xc6a, "lea", "eax", "[edx+0x18]"),
    ))

    callback = anchors(stage1_path, stage1, STAGE1_BASE, STAGE1_RANGES, (
        (0x616, "push", "0x1005e"), (0x620, "call", "dword ptr [eax+0x18]"),
        (0x63a, "mov", "ecx", "0x80000001"), (0xcdd, "cpuid"),
        (0x6b5, "call", "dword ptr [ecx+0x28]"),
        (0x6bc, "mov", "dword ptr [esp+0x18]", "0x88"),
        (0x6c6, "mov", "edx", "0x9b1ea00"),
        (0x6d0, "mov", "ecx", "0x9b1ede8"), (0x6d6, "call", "0x9b1cb77"),
        (0x6e9, "cmp", "dword ptr [esp+0x18]", "0x20"),
        (0x6f7, "and", "eax", "0xfc000000"), (0x6fc, "add", "eax", "0x10000000"),
        (0x703, "call", "0x9b1bb68"), (0x1600, "mov", "ecx", "0x9b1ea30"),
        (0x163a, "call", "dword ptr [eax]"),
        (0x720, "cmp", "dword ptr [esp+eax*8+0x20]", "ebp"),
        (0x726, "cmp", "dword ptr [esp+eax*8+0x1c]", "0x10"),
        (0x739, "mov", "ebp", "0x20000031"), (0x73e, "mov", "esi", "0x9b1eb60"),
        (0x745, "call", "dword ptr [eax+0x14]"), (0x751, "call", "dword ptr [eax+0x1c]"),
        (0x770, "shl", "eax", "0xc"), (0x77e, "push", "0x10"),
        (0x78e, "call", "0x9b1da3f"), (0x24fd, "call", "dword ptr [esi+0x4c]"),
        (0x7b0, "and", "dword ptr [edi+esi*8+0x4]", "0x0"),
        (0x7bf, "mov", "ecx", "0x9b1ea00"), (0x7c4, "call", "0x9b1d926"),
        (0x7d3, "add", "eax", "0x80000009"),
    ))
    consumer = anchors(cpu_path, cpu, CPU_BASE, CPU_RANGES, (
        (0x36c, "mov", "ecx", "0x9b8bde0"), (0x371, "call", "0x9b8bb61"),
        (0x3fa, "mov", "esi", "dword ptr [edi+0x2a]"),
        (0x403, "lea", "edx", "[edi+0x2e]"), (0x43d, "add", "edx", "0x18"),
        (0x64a, "mov", "ecx", "0x9b8bdf0"), (0x64f, "call", "0x9b8bc8a"),
        (0x654, "lea", "eax", "[esp+0x48]"), (0x65f, "call", "dword ptr [eax]"),
        (0x66b, "mov", "ecx", "0x9b8bda0"), (0x670, "call", "0x9b8bb61"),
        (0x677, "lea", "ecx", "[edx+0x18]"), (0x686, "cmp", "dword ptr [edx]", "0x10"),
        (0x68d, "add", "ecx", "dword ptr [eax+0x4]"), (0x6a1, "lea", "ebp", "[ecx+0x10]"),
        (0x6a8, "shl", "ebp", "0xc"), (0x6bf, "add", "ebp", "0x2000000"),
        (0x6cf, "sub", "ecx", "dword ptr [esp+0x40]"),
        (0x967, "mov", "ecx", "dword ptr [esp+0x40]"), (0x96f, "sub", "ecx", "ebp"),
        (0x985, "call", "dword ptr [edx+0x44]"),
    ))
    pei = amd_stream(fd)[0x6c84:0x6c84 + 14944]
    dxe = pinned(inventory.parent / "decoded-main.bin", MAIN_STREAM)[0x8ccdc:0x8ccdc + 65936]
    defaults = {name: pcd_defaults(db) for name, db in (("PEI", pei), ("DXE", dxe))}
    p, d = defaults.values()
    need((p["table_sha256"], p["pages"]) == (d["table_sha256"], d["pages"]) and
         p["pages"] == 29312, "fallback table differs between PEI and DXE")

    return {"stage1_sha256": STAGE1, "consumer_sha256": CPU_MEM,
            "memory_map_producer_sha256": MEMORY_MAP_PE, "memory_map_guid": str(MEMORY_MAP_GUID),
            "memory_type_guid": str(MEMORY_TYPE_GUID), "stage1_rva": 0x69c,
            "install_pei_memory_call_rva": 0x985,
            "pcd_default_token": hex(DEFAULT_TOKEN), "pcd_cpuid_token": hex(CPUID_TOKEN),
            "callback": callback, "consumer": consumer, "memory_map_producer": producer,
            "defaults": defaults,
            "scope": "Static instruction and PCD evidence for PEI memory reservation; no live variables, dispatch, or DRAM training."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("fd", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.inventory, args.fd.read_bytes()), indent=2))


if __name__ == "__main__":
    main()
