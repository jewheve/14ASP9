#!/usr/bin/env python3
"""Cross-check local REA extractions and trace the original AMD APOB handoff."""

import argparse
from collections import Counter
import json
from pathlib import Path
import struct

from amd_directory_inventory import EXPECTED as FD, scan, sha
from pcd_inventory import amd_stream
from verify_amd_memory_map_source import APOB_HOB, audit
from verify_pmf7 import pinned
from verify_spd_cache_read import need


MAIN = "6f7266ae5c789447fa0b48d1bcaaa8c3e78131abc6483c9e510986b6eee8704a"
AMD = "24ad83fe94b86283b917349434117a39951413c7952398fad7666116cdc4d302"
SOC = "48265d505fcbd63f60a63a7f15de92d0ff72b04fe83425117d07802bf5757aaa"
BASE = 0x09bd0c60
ENTRY = 0x09bd2139
EXIT = 0x09bd225d
WRITER = (ENTRY - BASE, EXIT - BASE)
RANGES = ((0x494, 0x4a3), (0xace, 0xb88), (0x11a7, 0x11e0), (0x1484, 0x14d9),
          WRITER, (0x49cc, 0x4a0e), (0x4f60, 0x502f), (0x5271, 0x52ed))
INVENTORY = {
    "ffs": "a3c2a584c0569886834a88b5b281fb4db12a32bcf4f9eb33aba900c4d0f81f63",
    "pe": "e8ff8bb588a9502713d3802ce3b1802d238d890d65becda73ee31f2c02f52546",
}


def rea_result(root, name, operation, digest):
    report = json.loads((root / f"{name}.json").read_text())
    result = report["normalized_result"]
    need(report["operation"] == operation and report["subject"]["identity"]["sha256"] == digest,
         f"wrong REA operation or input: {name}")
    need(result["parser"] == {"name": "rea-uefi", "version": "1.0.0"}, "wrong REA parser")
    return result


def inspect(root, name, digest):
    result = rea_result(root, name, "inspect_uefi_firmware", digest)
    need(result["flash_image"]["sha256"] == digest, "wrong image in REA inspection")
    return result


def extraction(root, name, directory, digest, size):
    result = rea_result(root, name, "extract_uefi_firmware", digest)
    need(result["selection"] == {"offset": 0, "length": size, "source_stream": None,
                                  "target_kind": "whole-image"}, "unexpected REA selection")
    target = (root / directory).resolve()
    need(target.parent == root.resolve(), "extraction root escaped evidence directory")
    rows = result["files"]
    paths = {}
    for row in rows:
        rel = Path(row["relative_path"])
        path = (target / rel).resolve()
        need(not rel.is_absolute() and ".." not in rel.parts and path.is_relative_to(target)
             and path not in paths, "unsafe or duplicate REA path")
        need(path.stat().st_size == row["size"], "wrong extracted size")
        pinned(path, row["sha256"])
        paths[path] = row["sha256"]
    need(sum(row["size"] for row in rows) == result["published_bytes"], "REA byte count mismatch")
    return result, paths


def ffs_key(row, type_key):
    return (row["offset"], row["length"], row["guid"], row[type_key], row["sha256"])


def compare_ffs(files, inventory, stream):
    rea = {ffs_key(row, "type_code") for row in files}
    prior = {ffs_key(row, "type") for row in inventory if row["stream"] == stream}
    need(len(rea) == len(files) and rea == prior, f"FFS disagreement in {stream}")
    return len(rea)


def directory_evidence(fd, inspection):
    records, _ = scan(fd)
    prior = {(row["offset"], row["magic"]) for row in records if row["magic"].startswith("$")}
    rea = {(row["offset"], row["table_magic"]) for row in inspection["psp_tables"]}
    bl2 = prior - rea
    need(not rea - prior and bl2 == {(0x774370, "$BL2"), (0xcc0370, "$BL2")},
         "unexpected AMD directory agreement")
    rows = []
    for table in records:
        if (table["offset"], table["magic"]) not in bl2:
            continue
        start = table["offset"] + 16
        entries = []
        for i in range(table["entries"]):
            offset = start + i * table["entry_stride"]
            flags, size, source, destination = struct.unpack_from("<IIQQ", fd, offset)
            if flags & 0xff == 0x61:
                entries.append((offset, flags, size, source, destination))
        need(len(entries) == 1, "APOB entry missing or duplicate")
        offset, flags, size, source, destination = entries[0]
        need((flags, size, source, destination) == (0x61, 0, 0, 0x09f00000),
             "APOB entry fields differ")
        rows.append({"directory_fd_offset": table["offset"], "directory_sha256": table["sha256"],
                     "entry_fd_offset": offset, "entry_flags": flags, "size": size,
                     "source": source, "destination": destination})
    return {"matched_tables": len(rea), "missing_bl2_tables": rows}


def trace(path, image):
    need(image[0x8e00:0x8e10] == APOB_HOB.bytes_le, "wrong APOB GUID")
    instructions = audit(path, image, BASE, RANGES, (
        (0x09bd10fe, "call", "0x9bd20e4"),
        (0x09bd1e29, "mov", "ecx", "0x9bd9a60"),
        (0x09bd1e2e, "call", "0x9bd16fb"),
        (0x09bd1e37, "add", "eax", "0x18"),
        (0x09bd210c, "call", "0x9bd18a6"),
        (0x09bd2113, "jne", "0x9bd225d"),
        (0x09bd211d, "call", "0x9bd1e07"),
        (0x09bd2124, "je", "0x9bd225d"),
        (0x09bd213d, "or", "dl", "0xff"),
        (0x09bd2151, "mov", "cl", "0x61"),
        (0x09bd2153, "call", "0x9bd5c8f"),
        (0x09bd2169, "mov", "esi", "dword ptr [esp+0x18]"),
        (0x09bd217d, "cmp", "dword ptr [esi]", "0x424f5041"),
        (0x09bd21b7, "je", "0x9bd224e"),
        (0x09bd21c0, "je", "0x9bd224e"),
        (0x09bd21cf, "mov", "byte ptr [esp+0x28]", "0x1"),
        (0x09bd21d4, "mov", "ecx", "0x9bd9a60"),
        (0x09bd21d9, "mov", "dword ptr [esp+0x30]", "esi"),
        (0x09bd21dd, "mov", "dword ptr [esp+0x34]", "edi"),
        (0x09bd21e4, "mov", "dword ptr [esp+0x2c]", "eax"),
        (0x09bd21e8, "call", "0x9bd1766"),
        (0x09bd21ef, "je", "0x9bd2206"),
        (0x09bd21f1, "push", "0x1000"),
        (0x09bd21fc, "call", "0x9bd1676"),
        (0x09bd2244, "call", "0x9bd1798"),
        (0x09bd1751, "call", "dword ptr [esi+0x34]"),
        (0x09bd1769, "add", "edx", "0x18"),
        (0x09bd176c, "push", "0x4"),
        (0x09bd1790, "lea", "eax", "[edx+0x18]"),
        (0x09bd1799, "push", "0x30"),
        (0x09bd179c, "push", "0x2"),
        (0x09bd17d7, "mov", "dword ptr [esi+0x28]", "0xa"),
        (0x09bd5657, "mov", "edx", "0x324c4224"),
        (0x09bd565e, "call", "0x9bd51e5"),
        (0x09bd566c, "mov", "dword ptr [esi]", "edi"),
        (0x09bd5bc8, "call", "0x9bd55ea"),
        (0x09bd5c2c, "add", "edi", "0x18"),
        (0x09bd5c55, "mov", "edx", "dword ptr [edi+ebp*1+0x20]"),
        (0x09bd5c59, "mov", "esi", "dword ptr [edi+ebp*1+0x24]"),
        (0x09bd5c75, "mov", "dword ptr [eax]", "edx"),
        (0x09bd5c77, "mov", "dword ptr [eax+0x4]", "esi"),
        (0x09bd5ee8, "movzx", "eax", "cl"),
        (0x09bd5ef7, "shr", "ecx", "0x14"),
        (0x09bd5f02, "add", "edx", "0x18"),
        (0x09bd5f38, "mov", "eax", "dword ptr [edx+esi*1+0x20]"),
        (0x09bd5f3c, "mov", "ecx", "dword ptr [edx+esi*1+0x24]"),
        (0x09bd5f40, "mov", "edx", "dword ptr [ebp+0x18]"),
        (0x09bd5f45, "mov", "dword ptr [edx+0x4]", "ecx"),
    ))
    return {"module": "AmdSocFp8StxKrkPei", "sha256": SOC, "preferred_base": BASE,
            "caller_rva": 0x49e, "function_rva": 0x1484,
            "guid_hob": str(APOB_HOB), "guid_hob_payload_size": 0x1000,
            "observed_payload_offsets": {"present": 0, "size": 4, "address": 8},
            "allocation_hob": {"type": 2, "length": 0x30, "efi_memory_type": 10,
                               "length_granularity": 4096}, **instructions}


def summarize(root, inventory, fd):
    prior = {name: json.loads(pinned(inventory / f"{name}.json", digest))
             for name, digest in INVENTORY.items()}
    fd_result, main, amd = (inspect(root, name, digest) for name, digest in
                            (("fd", FD), ("main", MAIN), ("amd", AMD)))
    main_fv, = main["firmware_volumes"]
    amd_fv, nested = amd["firmware_volumes"]
    ffs = {label: compare_ffs(volume["ffs_files"], prior["ffs"], label) for label, volume in
           (("decoded-main", main_fv), ("amd-pei", amd_fv), ("amd-pei-2fd38", nested))}
    need(len(prior["ffs"]) == sum(ffs.values()), "uncompared historical FFS rows")
    outer, outer_paths = extraction(root, "extract", "extracted", FD, len(fd))
    amd_bytes = amd_stream(fd)
    inner, inner_paths = extraction(root, "amd-extract", "amd-extracted", AMD, len(amd_bytes))
    need(MAIN in outer_paths.values() and sha(amd_bytes) == AMD, "missing decoded stream")
    pe_counts = Counter()
    need(len({row["sha256"] for row in prior["pe"]}) == len(prior["pe"]), "nonunique PE inventory")
    outside = set(outer_paths.values())
    inside = set(inner_paths.values())
    for row in prior["pe"]:
        in_main = row["stream"] == "decoded-main"
        need(row["sha256"] in (outside if in_main else inside), "missing original PE")
        pe_counts["decoded-main" if in_main else "amd-pei-family"] += 1
    path, = (path for path, digest in inner_paths.items() if digest == SOC)
    soc = pinned(path, SOC)
    entry, = (row for row in prior["pe"] if row["sha256"] == SOC)
    offset = entry["offset"]
    need(soc == amd_bytes[offset:offset + entry["length"]], "PE differs from decoded AMD bytes")
    provenance, = (row for row in inner["files"] if row["sha256"] == SOC)
    need(provenance["ffs_file"]["guid"] == entry["ffs_guid"] and
         provenance["ffs_file"]["ui_string"] == entry["name"] and
         provenance["original_file_range"] == {"offset": offset, "length": len(soc)},
         "REA PE context differs")
    nvram = rea_result(root, "nvram", "inspect_uefi_nvram", FD)
    counts = {
        name: {"files_verified": len(result["files"]), "bytes_verified": result["published_bytes"],
               "derivations": len(result["derivations"]), "coverage_label": result["coverage"],
               "recorded_gaps": dict(sorted(Counter(row["kind"] for row in
                                                     result["extraction_gaps"]).items()))}
        for name, result in (("fd", outer), ("amd-pei", inner))
    }
    return {"fd_sha256": FD, "main_sha256": MAIN, "amd_pei_sha256": AMD,
            "rea_parser": fd_result["parser"], "extract": counts,
            "matched_ffs_records": ffs, "matched_pe_images": dict(pe_counts),
            "directories": directory_evidence(fd, fd_result),
            "rea_nvram": {"ami_nvar_stores": len(nvram["stores"]),
                          "edk2_stores": len(nvram["edk2_stores"])},
            "apob_writer": {"amd_stream_offset": offset, "ffs_guid": entry["ffs_guid"],
                            **trace(path, soc)},
            "scope": "Local extraction cross-check and static PEI trace; no live APOB or training."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fd", type=Path)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("rea_evidence", type=Path)
    args = parser.parse_args()
    print(json.dumps(summarize(args.rea_evidence, args.inventory, pinned(args.fd, FD)), indent=2))


if __name__ == "__main__":
    main()
