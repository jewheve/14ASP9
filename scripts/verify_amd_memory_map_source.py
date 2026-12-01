#!/usr/bin/env python3
"""Verify the APOB-to-memory-map PPI chain in the pinned PSCN24WW images."""

import argparse
import json
from pathlib import Path
import uuid

from verify_pei_memory_reservation import MEMORY_MAP_BASE, MEMORY_MAP_PE, anchors
from verify_pmf7 import pinned
from verify_spd_cache_read import need


PROVIDER = "cb21466792475ba4c90c542f9b10d896a268ce5d39f61777de500ff4ed985d44"
PROVIDER_BASE = 0x09bcfa00
PPI = uuid.UUID("e54e6e84-020b-4081-8156-37e9c62c1ed6")
APOB_HOB = uuid.UUID("30b174f3-7712-4cca-bd13-d0b8a8801997")
PROVIDER_RANGES = ((0x39e, 0x433), (0x4eb, 0x518), (0x535, 0x56e),
                   (0x639, 0x6bd), (0x751, 0x7b5))
BUILDER_RANGES = ((0x3dc, 0x425), (0xa11, 0xa90))


def audit(path, image, base, ranges, expected):
    return anchors(path, image, base, ranges,
                   [(address - base, op, *args) for address, op, *args in expected])


def verify(inventory):
    pe = inventory / "local-only/pe"
    provider_path = pe / f"{PROVIDER}.efi"
    builder_path = pe / f"{MEMORY_MAP_PE}.efi"
    provider = pinned(provider_path, PROVIDER)
    builder = pinned(builder_path, MEMORY_MAP_PE)
    need(provider[0xeb0:0xec0] == builder[0x11a0:0x11b0] == PPI.bytes_le,
         "memory map PPI identity differs")
    need(provider[0xed0:0xee0] == APOB_HOB.bytes_le, "APOB HOB identity differs")
    origin = audit(provider_path, provider, PROVIDER_BASE, PROVIDER_RANGES, (
        (0x09bcfdb2, "push", "0x9"), (0x09bcfdb5, "mov", "edx", "ecx"),
        (0x09bcfdb7, "call", "0x9bd013f"), (0x09bcfdc1, "jne", "0x9bcfe2d"),
        (0x09bcfde5, "imul", "edi", "esi", "0x18"),
        (0x09bcfdeb, "add", "edi", "0x1d8"),
        (0x09bcfdf3, "call", "dword ptr [ecx+0x4c]"),
        (0x09bcfe13, "lea", "ecx", "[edx+0x40]"),
        (0x09bcfe1b, "mov", "ecx", "dword ptr [edx+0x30]"),
        (0x09bcfe1e, "mov", "edx", "dword ptr [edx+0x34]"),
        (0x09bcfe29, "mov", "dword ptr [eax]", "esi"),
        (0x09bcfeeb, "mov", "dword ptr [eax+0x4]", "0x9bd08b0"),
        (0x09bcff01, "mov", "dword ptr [eax+0x34]", "0x9bcfd9e"),
        (0x09bcff0e, "call", "dword ptr [eax+0x18]"),
        (0x09bcff57, "mov", "ecx", "0x9bd08d0"),
        (0x09bcff5c, "call", "0x9bd0520"), (0x09bcff65, "add", "eax", "0x18"),
        (0x09bd0039, "cmp", "dword ptr [ebx]", "0x424f5041"),
        (0x09bd0059, "cmp", "dword ptr [ebx+0x4]", "0x5"),
        (0x09bd0070, "cmp", "dword ptr [esi]", "eax"),
        (0x09bd0078, "cmp", "dword ptr [esi+0x4]", "eax"),
        (0x09bd009e, "mov", "eax", "dword ptr [esi+0xc]"),
        (0x09bd0184, "call", "0x9bcff6e"),
        (0x09bd01a4, "cmp", "dword ptr [esi+0x8]", "0x0"),
        (0x09bd01b2, "cmp", "eax", "0x1"),
    ))
    publication = audit(builder_path, builder, MEMORY_MAP_BASE, BUILDER_RANGES, (
        (0x09c0f19f, "push", "0x9c0ff60"),
        (0x09c0f1a5, "call", "dword ptr [eax+0x20]"),
        (0x09c0f1c7, "call", "dword ptr [eax+0x34]"),
        (0x09c0f1d5, "cmp", "dword ptr [esp+0x24]", "ebx"),
        (0x09c0f1db, "mov", "eax", "0x8000000e"),
        (0x09c0f7d4, "imul", "esi", "ebp", "0x18"),
        (0x09c0f7e3, "add", "esi", "0x2e"),
        (0x09c0f838, "call", "0x9c0fa03"),
        (0x09c0f848, "call", "0x9c0fe2d"),
    ))
    return {"provider_sha256": PROVIDER, "builder_sha256": MEMORY_MAP_PE,
            "memory_map_ppi": str(PPI), "apob_input_hob": str(APOB_HOB),
            "provider_slot_offset": 0x34, "provider_method_rva": 0x39e,
            "apob_selector": [9, 9], "selected_instance": 0,
            "provider": origin, "builder": publication,
            "scope": "Static input provenance; original instructions and GUIDs, no runtime APOB capture or DRAM training."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.inventory), indent=2))


if __name__ == "__main__":
    main()
