#!/usr/bin/env python3
"""Discover same-state EFI variable argument candidates from original raw p-code."""

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from shutil import copyfile

from dependency_xrefs import locate
from setup_code_xrefs import LengthChecker, objdump_refs
from setup_ifr_map import sha, write
from setup_pcode_flow import Trace, load_pcode, number, pointer_value, take
from setup_store_inventory import survey
from verify_stage56_setup import load_database


def module_file(work, module):
    return work / "inventory/local-only/pe" / (module["sha256"] + ".efi")


def prepare(work, output, batches, tables):
    inventory = survey(work, tables)
    pairs = defaultdict(dict)
    for ident, row in inventory["records"].items():
        name, guid = row["name"], row["guid"]
        if not name:
            continue
        for hit in row["modules"]:
            if hit["name_offsets"] and hit["guid_offsets"]:
                pairs[hit["module"]].setdefault((name, guid), {
                    "name": name, "guid": guid, "ids": [], "names": hit["name_offsets"],
                    "guids": hit["guid_offsets"],
                })["ids"].append(ident)

    def locate_anchors(module):
        path = module_file(work, module)
        binary = path.read_bytes()
        if sha(binary) != module["sha256"]:
            raise ValueError("candidate PE hash mismatch")
        identities = list(pairs[module["id"]].values())
        for row in identities:
            for key, width in (("names", len(row["name"].encode("utf-16le")) + 2), ("guids", 16)):
                row[key] = [rva for pos in row[key] if (rva := locate(module, pos, width)[1]) is not None]
        targets = {va for row in identities for key in ("names", "guids") for va in row[key]}
        refs = objdump_refs(module, path, binary, targets)
        anchors = sorted({pc for group in refs.values() for pc, _, _ in group})
        return {"module": module["id"], "sha256": module["sha256"],
                "anchors": anchors, "identities": identities}

    output.mkdir()
    inputs = [output / f"batch-{batch}" for batch in range(batches)]
    for directory in inputs:
        directory.mkdir()
    modules = [module for module in tables["modules"] if module["id"] in pairs]
    with ThreadPoolExecutor(max_workers=4) as pool:
        result = list(pool.map(locate_anchors, modules))
    seen = set()
    for row in sorted(result, key=lambda row: -len(row["anchors"])):
        digest = row["sha256"]
        if digest in seen or not row["anchors"]:
            continue
        name = digest + ".efi"
        copyfile(work / "inventory/local-only/pe" / name, inputs[len(seen) % batches] / name)
        (output / (name + ".tsv")).write_text("".join(f"{pc:x}\n" for pc in row["anchors"]))
        seen.add(digest)
    write(output / "manifest.json", result)


def shape(value):
    if (address := number(value)) is not None:
        return ("null", 0) if address == 0 else ("constant", address)
    pointer = pointer_value(value)
    if pointer is not None and pointer.allocation is None:
        return ("stack_relative", pointer.offset)
    return ("unknown", None)


def find_calls(program, identities, entries, include_stop_observations=False):
    base = program[0]
    pairs = defaultdict(list)
    for row in identities:
        for name in row["names"]:
            for guid in row["guids"]:
                pairs[base + name, base + guid].append(row)
    candidates = set()
    states = 0
    stop_reasons = Counter()
    stop_observations = []

    def observe(trace, state, site, destination, kind):
        for start in (0, 1):
            name, guid = (number(trace.argument(state, i)) for i in (start, start + 1))
            if (name, guid) not in pairs:
                continue
            length = trace.argument(state, start + 3)
            data = trace.argument(state, start + 4)
            third = trace.argument(state, start + 2)
            length_shape = shape(length)
            cells, offset = trace.access(state, length, trace.width)
            size_at_pointer = number(take(cells, offset, trace.width)) if cells is not None else None
            for row in pairs[name, guid]:
                candidates.add((site, kind, destination, start, row["name"], row["guid"],
                                name - base, guid - base, entry, shape(third), length_shape,
                                shape(data), size_at_pointer))

    trace = Trace(program, {}, budget=1600, observe_call=observe)
    for entry in sorted(entries):
        result = trace.run(entry, 0)
        states += result["states"]
        for unresolved in result["unresolved"]:
            reason = unresolved["reason"]
            category = reason if not reason.startswith("call_") else "direct_call"
            stop_reasons[category] += 1
            stop_observations.append({"function_entry_rva": entry,
                                      "stop_rva": unresolved["rva"],
                                      "reason": category,
                                      "direct_target_rva": int(reason[5:], 0)
                                      if reason.startswith("call_") else None,
                                      "states_in_entry": result["states"]})
    by_site = defaultdict(set)
    for row in candidates:
        by_site[row[:8] + row[9:]].add(row[8])
    rows = []
    for row, starts in sorted(by_site.items(), key=lambda item: repr(item[0])):
        site, kind, target, first, name, guid, name_rva, guid_rva, third, length, data, size = row
        rows.append({"site_rva": site, "operation": kind, "target_rva": target,
                     "name_argument": first, "name": name, "guid": guid, "name_rva": name_rva,
                     "guid_rva": guid_rva, "store_ids": sorted({ident for item in pairs[base + name_rva, base + guid_rva]
                                                              for ident in item["ids"]}),
                     "trace_starts": sorted(starts), "argument_3": third, "argument_4": length,
                     "argument_5": data, "argument_4_pointed_value": size})
    result = (rows, states, dict(sorted(stop_reasons.items())))
    if not include_stop_observations:
        return result
    return (*result, sorted(stop_observations,
                            key=lambda row: (row["function_entry_rva"], row["stop_rva"],
                                             row["reason"], row["direct_target_rva"] or -1)))


def analyze(work, workspace, library, tables):
    modules = {row["id"]: row for row in tables["modules"]}
    checker = LengthChecker(library)
    rows = []
    for item in json.loads((workspace / "manifest.json").read_text()):
        name = item["sha256"] + ".efi"
        exported, summary = (workspace / (name + suffix) for suffix in (".pcode", ".entries.tsv"))
        module = modules[item["module"]]
        row = {"module": module["id"], "sha256": module["sha256"],
               "anchors": len(item["anchors"])}
        if not item["anchors"] or not (exported.is_file() and summary.is_file()):
            row["status"] = "NO_OPERAND_ANCHORS" if not item["anchors"] else "EXPORT_UNAVAILABLE"
            rows.append(row)
            continue
        program = load_pcode(exported)
        code = program[-1]
        binary = module_file(work, module).read_bytes()
        width = 8 if module["machine"] == 0x8664 else 4
        if sha(binary) != module["sha256"] or program[:2] != (module["image_base"], width):
            raise ValueError("p-code PE identity mismatch")
        windows = {(pc, pc + size) for pc, (size, _) in code.items()}
        if any(end - pc != length for (pc, end), length in checker.widths(
                module, binary, windows).items()):
            raise ValueError(f"p-code and LLVM instruction boundaries differ: {module['id']}")
        starts = set()
        skipped = Counter()
        observed = []
        for line in summary.read_text().splitlines():
            anchor, function = line.split("\t")
            pc = int(anchor, 16)
            observed.append(pc)
            if function in {"missing_instruction", "missing_function", "large_function"}:
                skipped[function] += 1
            else:
                starts.update((pc, int(function, 16)))
        if observed != item["anchors"] or not starts <= code.keys():
            raise ValueError("p-code export disagrees with the anchor manifest")
        calls, states, stops, stop_observations = find_calls(
            program, item["identities"], starts, include_stop_observations=True)
        rows.append(dict(row, status="CANDIDATE", instructions=len(code), abstract_states=states,
                         skipped_anchors=dict(sorted(skipped.items())), stops=stops,
                         stop_observations=stop_observations, calls=calls))
    return {"status": "CANDIDATE",
            "scope": "Exact name and GUID addresses seen in the same modeled call state. "
                     "The name is the first argument for relative argument labels. "
                     "Anchored starts have synthetic incoming state. Service identity, "
                     "signature, reachability, data-pointer role and outcome require native review.",
            "modules": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("workspace", type=Path)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--prepare", type=int, metavar="BATCHES")
    modes.add_argument("--report", type=Path)
    parser.add_argument("--llvm-library", type=Path)
    args = parser.parse_args()
    tables, _, _, _ = load_database()
    if args.prepare is not None:
        if args.prepare < 1:
            parser.error("--prepare requires a positive batch count")
        prepare(args.work, args.workspace, args.prepare, tables)
    else:
        if args.llvm_library is None:
            parser.error("--report requires --llvm-library")
        write(args.report, analyze(args.work, args.workspace, args.llvm_library, tables))


if __name__ == "__main__":
    main()
