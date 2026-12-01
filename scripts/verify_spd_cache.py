#!/usr/bin/env python3
"""Verify scoped SPD cache selection and board-ID PCD evidence offline."""

import argparse
import ctypes
import itertools
import json
import subprocess
import tempfile
import uuid
from pathlib import Path

from pcd_inventory import amd_stream, parse
from prepare_inventory import pe as parse_pe
from verify_pmf7 import pinned

SPD = "0447e64d0c688aecc1f324603f92610a7c5910f72c529924d56bb6bb6f2b0c01"
PRODUCER = "1ed20987816edd1d3c86782ec38f7a4242229333bd76fa039bc1199509b2f957"
CACHE_DXE = "3e98c6d3a50a804ebe85e6af05ecb0c5f672f3d8325037cb2620e638146ce571"
BOARD_ID = "4efc63ac34b0e99094c1ff32d614e18a6c81b04cf64c725736a47862a49ec4b0"
MAIN = "6f7266ae5c789447fa0b48d1bcaaa8c3e78131abc6483c9e510986b6eee8704a"


def require_bytes(data, offset, expected):
    expected = bytes.fromhex(expected)
    if data[offset:offset + len(expected)] != expected:
        raise ValueError(f"unexpected instruction bytes at {offset:#x}")


def describe_spd(pe):
    consumer = pinned(pe / f"{SPD}.efi", SPD)
    producer = pinned(pe / f"{PRODUCER}.efi", PRODUCER)
    cache = pinned(pe / f"{CACHE_DXE}.efi", CACHE_DXE)
    # Check the actual comparison operands, back-edge, and IA-32 address calculation.
    require_bytes(consumer, 0x323, "83 c6 02")
    require_bytes(consumer, 0x329, "3a 7e ff 75 04 3a 1e 74 1f 47 83 c6 05")
    require_bytes(consumer, 0x34D, "3b f8 72 d8")
    require_bytes(consumer, 0x35E, "81 c7 d8 eb ff ff")
    require_bytes(consumer, 0x366, "c1 e7 09")
    sections = {section["name"]: section for section in parse_pe(cache)["sections"]}
    text = sections[".text"]
    data = sections[".data"]
    rva_bias = text["rva"] - text["file_offset"]
    dxe_hob_offset = data["file_offset"] + 0x4030 - data["rva"]
    require_bytes(cache, 0x1A83 - rva_bias, "41 bc 00 b0 d7 ff")
    require_bytes(cache, 0x1A8C - rva_bias, "0f b6 c1 c1 e0 09")
    if not (producer[0x700:0x710] == consumer[0x6F0:0x700] ==
            cache[dxe_hob_offset:dxe_hob_offset + 16]):
        raise ValueError("SPD HOB GUID mismatch")
    shift = consumer[0x368]
    bias = int.from_bytes(consumer[0x360:0x364], "little", signed=True)
    cache_base = (bias << shift) & 0xffffffff
    if (cache_base != int.from_bytes(cache[0x1A85 - rva_bias:0x1A89 - rva_bias], "little")
            or cache[0x1A91 - rva_bias] != shift):
        raise ValueError("SPD cache address layout mismatch")
    return consumer[0x335], shift, bias, cache_base, producer[0x750:0x764]


def board_id_pcd(pe, main, amd):
    board = pinned(pe / f"{BOARD_ID}.efi", BOARD_ID)
    require_bytes(board, 0x282, "68 12 00 00 19")
    require_bytes(board, 0x28C, "ff 50 18")
    require_bytes(board, 0x2A7, "bd 32 00 00 20")
    require_bytes(board, 0x2B2, "ff 50 10")
    require_bytes(board, 0x309, "ff 50 2c")
    require_bytes(board, 0x368, "01 38")
    require_bytes(board, 0x420, uuid.UUID("01f34d25-4de2-23ad-3ff3-36353ff323f1").bytes_le.hex())
    keys = (
        (str(uuid.UUID(bytes_le=board[0x450:0x460])), 0x19000012),
        (str(uuid.UUID(bytes_le=board[0x470:0x480])), 0x20000032),
    )
    report = {}
    for name, blob in (("amd-pei", amd[0x6C84:0x6C84 + 14944]),
                       ("decoded-main", main[0x8CCDC:0x8CCDC + 65936])):
        db = parse(blob)
        entries = []
        for namespace, token in keys:
            mapping, = (m for m in db["mappings"] if m["external_token"] == token
                        and db["guid_table"][m["guid_index"]] == namespace)
            desc = db["descriptors"][mapping["local_token"] - 1]
            offset = desc["offset"]
            value = int.from_bytes(blob[offset:offset + desc["reference_width"]], "little")
            if desc["state"] == "zero-initialized area":
                value = 0
            entries.append({"namespace": namespace, "token": f"{token:#x}", "static_default": value,
                            "local_token": mapping["local_token"], "type": desc["datum_type"],
                            "state": desc["state"], "data_offset": offset})
        if [(d["type"], d["static_default"]) for d in entries] != [("BOOL", 1), ("UINT64", 0)]:
            raise ValueError("unexpected board ID token defaults")
        report[name] = entries
    return report


def check_model(stride, shift, bias, default_records):
    scenarios = [("firmware_records", default_records, list(itertools.product(range(256), repeat=2)))]
    synthetic = bytes([x for i in range(255) for x in (0, i, 64, 0, 0)])
    scenarios.extend((f"mock_{count}", synthetic[:count * 5],
                      [(0, 64), (max(0, count - 1), 64), (255, 64), (0, 63)])
                     for count in (0, 1, 2, 128, 255))
    scenarios.append(("duplicate_key", synthetic[:5] * 2, [(0, 64), (0, 65)]))
    source = Path(__file__).resolve().parent.parent / "recovered/spd_cache_model.c"
    totals = {}
    with tempfile.TemporaryDirectory(prefix="verify-spd-cache-") as tmp:
        for build, flags in (("O2", ["-O2"]), ("UBSan", ["-O0", "-fsanitize=undefined"])):
            library = Path(tmp) / f"{build}.so"
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                            *flags, source, "-o", library], check=True, timeout=30)
            model = ctypes.CDLL(str(library)).model_spd_cache_location
            model.argtypes = [ctypes.c_char_p, ctypes.c_uint8, ctypes.c_uint8, ctypes.c_uint8]
            model.restype = ctypes.c_uint32
            totals[build] = 0
            for label, table, keys in scenarios:
                count = len(table) // stride
                for first, second in keys:
                    index = next((n for n in range(count)
                                  if table[n * stride + 1:n * stride + 3] == bytes((first, second))), count)
                    expected = ((index + bias) << shift) & 0xffffffff
                    if model(table, count, first, second) != expected:
                        raise ValueError(f"candidate selection mismatch: {label}, {first}, {second}")
                    totals[build] += 1
    return totals


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work_inventory", type=Path)
    parser.add_argument("fd", type=Path)
    args = parser.parse_args()
    inventory = args.work_inventory
    pe = inventory / "inventory/local-only/pe"
    stride, shift, bias, cache_base, records = describe_spd(pe)
    board_id = board_id_pcd(pe, pinned(inventory / "decoded-main.bin", MAIN), amd_stream(args.fd.read_bytes()))
    results = check_model(stride, shift, bias, records)
    print(json.dumps({
        "consumer_sha256": SPD,
        "hob_producer_sha256": PRODUCER,
        "cache_dxe_sha256": CACHE_DXE,
        "board_id_peim_sha256": BOARD_ID,
        "record_stride": stride,
        "cache_entry_bytes": 1 << shift,
        "static_address_base": f"{cache_base:#010x}",
        "board_id_pcd_static": board_id,
        "compiled_model_cases": results,
        "scope": "hash-pinned instruction operands and stable-count software model; no CPU execution of PEI, bus access or mapping of firmware addresses to FD offsets",
    }, indent=2))


if __name__ == "__main__":
    main()
