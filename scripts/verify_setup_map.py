#!/usr/bin/env python3
"""Check the Stage 55 database, an independent IFR export, and reviewed code windows."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re
import subprocess
from uuid import UUID

from dependency_xrefs import rva_to_file
from prepare_inventory import checked
from setup_code_xrefs import SCAN_CODE, LengthChecker
from setup_ifr_map import read, sha, walk_ifr, write


def require(condition, message):
    if not condition:
        raise ValueError(message)


def independent_ifr(directory, main, catalog):
    header = "Program version: 1.6.1, Extraction mode: UEFI, SHA256: " + sha(main)
    # Verbose reference output lists independent offsets and opcode lengths for
    # every plausible language pairing. Validate one identical projection per
    # first opcode, regardless of the tool's global string pairing choices.
    first_opcode = {}
    files = sorted(directory.glob("*.en-US.uefi.ifr.txt"))
    pattern = re.compile(r"\{((?:\s+[0-9a-f]{2})+)\s*\}\s*$", re.I)
    for path in files:
        with path.open(encoding="utf-8") as handle:
            require(handle.readline().strip() == header, "independent IFR input/version mismatch")
            rows = []
            pieces = re.split(r"(?m)^0x([0-9a-fA-F]+):", handle.read())
            for pc, text in zip(pieces[1::2], pieces[2::2]):
                match = pattern.search(text)
                if match:
                    raw = bytes.fromhex(match[1])
                    rows.append((int(pc, 16), raw[0], len(raw)))
            require(bool(rows), "independent IFR empty export")
            unique = first_opcode.setdefault(rows[0][0], rows)
            require(unique == rows, "reference parser changed IFR rows by language pairing")
    expected = {p["offset"] + 4: p for p in catalog if p["type"] == "forms" and p["stream"] == "decoded-main"}
    require(set(expected) == set(first_opcode), "reference parser and catalog disagree on starts")
    opcodes = 0
    for first, package in expected.items():
        rows, _ = walk_ifr(main, first, first - 4 + package["length"])
        lengths = [(offset, op, len(raw)) for offset, op, _, raw, _ in rows]
        require(lengths == first_opcode[first], f"IFR layout mismatch at {first:#x}")
        require(len(lengths) == package["opcode_count"], "catalog opcode count mismatch")
        opcodes += len(lengths)
    return {"exports": len(files), "distinct_forms_packages": len(first_opcode), "opcode_ranges": opcodes}


def decode_windows(work, paths, modules, library):
    checker = LengthChecker(library)
    selected = {}
    reports = []
    for item in paths:
        locations = []
        for location in item["locations"]:
            key = location["module"]
            if key not in selected:
                module = modules[key]
                pe = work / "inventory/local-only/pe" / (module["sha256"] + ".efi")
                binary = checked(pe.read_bytes(), module["sha256"])
                proc = subprocess.run(["objdump", "-dw", "-Mintel", str(pe)],
                                      check=True, capture_output=True, text=True, timeout=90)
                code = []
                for line in proc.stdout.splitlines():
                    if match := SCAN_CODE.match(line):
                        start = int(match[1], 16) - module["image_base"]
                        raw = bytes.fromhex(match[2])
                        code.append((start, start + len(raw), raw))
                selected[key] = module, binary, code
            module, binary, code = selected[key]
            ranges = []
            for start, end in location["windows"]:
                rows = [(a, b, raw) for a, b, raw in code if start <= a < b <= end]
                require(bool(rows), f"empty instruction window {item['id']} {module['name']} {start:x}")
                require(all(left[1] == right[0] for left, right in zip(rows, rows[1:])),
                        f"noncontiguous original instruction rows at {start:x}")
                first, last = rows[0][0], rows[-1][1]
                position = rva_to_file(module, first, last - first)
                actual = binary[position:position + last - first]
                require(actual == b"".join(raw for _, _, raw in rows), "GNU original byte disagreement")
                widths = checker.widths(module, binary, [(a, b) for a, b, _ in rows])
                require(all(b - a == widths[a, b] for a, b, _ in rows), "LLVM length disagreement")
                ranges.append({"rva": [first, last], "pe_offset": position, "sha256": sha(actual),
                               "instruction_count": len(rows)})
            locations.append({"module": key, "module_sha256": module["sha256"], "ranges": ranges})
        data_checks = []
        for anchor in item.get("data_checks", []):
            module, binary, _ = selected[anchor["module"]]
            if "guid" in anchor:
                expected = UUID(anchor["guid"]).bytes_le
            elif "utf16" in anchor:
                expected = anchor["utf16"].encode("utf-16le") + b"\0\0"
            else:
                expected = anchor["value"].to_bytes(anchor["width"], "little")
            offset = rva_to_file(module, anchor["rva"], len(expected))
            raw = binary[offset:offset + len(expected)]
            require(raw == expected, f"original data operand disagreement in {item['id']}")
            data_checks.append(dict(anchor, pe_offset=offset, length=len(raw), sha256=sha(raw)))
        call_checks = []
        for edge in item.get("call_checks", []):
            module, binary, code = selected[edge["module"]]
            start = edge["rva"]
            offset = rva_to_file(module, start, 5)
            raw = binary[offset:offset + 5]
            require((start, start + 5, raw) in code, f"missing direct call in {item['id']}")
            require(raw[0] == 0xe8 and start + 5 + int.from_bytes(raw[1:], "little", signed=True) == edge["target_rva"],
                    f"original direct call target disagreement in {item['id']}")
            call_checks.append(dict(edge, pe_offset=offset, sha256=sha(raw)))
        reports.append({"id": item["id"], "locations": locations, "data_checks": data_checks,
                        **({"call_checks": call_checks} if call_checks else {})})
    return reports


def check_database(db):
    records, tables = {}, {}
    for name in ("modules", "ffs", "depex", "packages", "formsets", "forms", "questions",
                 "varstores", "conditions", "ifr-extensions", "hii-containers", "xrefs",
                 "paths", "interfaces", "runtime-variables", "activation-tables", "observations", "unknowns"):
        tables[name] = read(db / f"{name}.json")
        for row in tables[name]:
            require(row["id"] not in records, f"duplicate key {row['id']}")
            records[row["id"]] = row

    prefixes = {key.split(":")[0] + ":" for key in records if ":" in key}
    for row in records.values():
        def visit(value):
            if isinstance(value, dict):
                for leaf in value.values():
                    visit(leaf)
            elif isinstance(value, list):
                for item in value:
                    visit(item)
            elif isinstance(value, str) and value.partition(":")[0] + ":" in prefixes:
                require(value.removesuffix(":length_prefix") in records, f"unresolved record key {value}")
        visit(row)
    for q in tables["questions"]:
        require(q["form"] in records and q["formset"] == records[q["form"]]["formset"], "wrong parent form")
        if "varstore" in q:
            require(q["varstore_id"] == records[q["varstore"]]["varstore_id"], "wrong varstore join")
    for observation in tables["observations"]:
        require(observation["status"] == "OWNER_REPORTED", "unexpected owner observation status")
    for row in tables["paths"] + tables["observations"]:
        for key in ("records", "related", "open", "observations"):
            require(all(identifier in records for identifier in row.get(key, [])), f"unresolved {key} in {row['id']}")
    return tables, records


def check_profiles(work, tables, records):
    module = next(m for m in tables["modules"] if m["name"] == "H2OFormBrowserDxe")
    binary = checked((work / "inventory/local-only/pe" / (module["sha256"] + ".efi")).read_bytes(), module["sha256"])
    result = []
    for table in tables["activation-tables"]:
        start = rva_to_file(module, table["table_rva"], 200)
        rows = [(str(UUID(bytes_le=binary[p:p + 16])), binary[p + 16])
                for p in range(start, start + 200, 20)]
        expected = [(records[row["formset"]]["guid"], row["enabled"]) for row in table["rows"]]
        require(rows == expected, "profile table bytes disagree")
        require(sha(binary[start:start + 200]) == table["sha256"], "profile table hash")
        projected = [guid for guid, allowed in rows if allowed]
        available = set(projected[::2])
        require([guid for guid, enabled in reversed(rows) if enabled and guid in available] ==
                list(reversed(projected[::2])), "profile fixture order")
        result.append({"table": table["id"], "rows": len(rows), "enabled_rows": len(projected)})
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("database", type=Path)
    parser.add_argument("llvm_library", type=Path)
    parser.add_argument("ifr_export", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    tables, records = check_database(args.database)
    original = (args.work / "decoded-main.bin").read_bytes()
    checked(original, read(args.database / "inventory.json")["streams"]["decoded-main"]["sha256"])
    checks = dict(status="OFFLINE_TESTED",
                  tables={name: len(rows) for name, rows in tables.items()},
                  independent_ifr=independent_ifr(args.ifr_export, original, tables["packages"]),
                  profile_tables=check_profiles(args.work, tables, records),
                  path_audit=decode_windows(args.work, tables["paths"], records, args.llvm_library))
    write(args.report, checks)
    print(json.dumps({k: v for k, v in checks.items() if k != "path_audit"}, indent=2))


if __name__ == "__main__":
    main()
