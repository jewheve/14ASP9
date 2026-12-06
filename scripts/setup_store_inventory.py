#!/usr/bin/env python3
"""Survey exact EFI-name/GUID literals in the pinned module inventory."""

import argparse
from collections import defaultdict
from pathlib import Path
from uuid import UUID

from setup_ifr_map import sha, write
from verify_setup_map import require


def occurrences(binary, pattern, name=False):
    positions = []
    start = 0
    while (offset := binary.find(pattern, start)) >= 0:
        # Exclude a suffix of a longer ordinary EFI identifier. The bytes
        # preceding an independent packed literal need not be a UTF-16 NUL.
        left = binary[offset - 2:offset] if offset >= 2 else b""
        if not (name and len(left) == 2 and left[1] == 0 and
                (chr(left[0]).isascii() and (chr(left[0]).isalnum() or left[0] == 95))):
            positions.append(offset)
        start = offset + 1
    return positions


def survey(work, tables):
    selected = {row["id"]: (row.get("name"), row["guid"]) for row in tables["varstores"]}
    selected.update({row["id"]: (row["name"], row["guid"]) for row in tables["runtime-variables"]
                     if row["kind"] in {"EFI variable", "EFI global variable"}})
    names = {name: name.encode("utf-16le") + b"\0\0" for name, _ in selected.values() if name}
    guids = {guid: UUID(guid).bytes_le for _, guid in selected.values() if UUID(guid).int}
    by_pair = defaultdict(list)
    machines = defaultdict(int)
    for module in tables["modules"]:
        binary = (work / "inventory/local-only/pe" / (module["sha256"] + ".efi")).read_bytes()
        require(len(binary) == module["length"] and sha(binary) == module["sha256"], "wrong survey PE")
        machines[f"{module['machine']:#x}"] += 1
        name_hits = {name: occurrences(binary, data, name=True) for name, data in names.items()}
        guid_hits = {guid: occurrences(binary, data) for guid, data in guids.items()}
        for pair in set(selected.values()):
            name, guid = pair
            positions = name_hits.get(name, []), guid_hits.get(guid, [])
            if any(positions):
                by_pair[pair].append({"module": module["id"], "name_offsets": positions[0],
                                      "guid_offsets": positions[1]})
    return {
        "status": "CANDIDATE",
        "scope": "PE file offsets of literal identities. Same-PE name/GUID pairs are not call arguments.",
        "machines": dict(sorted(machines.items())),
        "records": {identifier: {"name": name, "guid": guid, "modules": by_pair[name, guid]}
                    for identifier, (name, guid) in selected.items()},
    }


def main():
    from verify_stage56_setup import load_database

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    tables, _, _, _ = load_database()
    write(args.report, survey(args.work, tables))


if __name__ == "__main__":
    main()
