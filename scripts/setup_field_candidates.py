#!/usr/bin/env python3
"""Find candidate uses of an IFR-backed output buffer in local PE files."""

import argparse
from collections import defaultdict
from pathlib import Path
import re
import subprocess
from typing import NamedTuple

from setup_code_xrefs import SCAN_CODE
from setup_ifr_map import sha, write
from verify_setup_map import require

DIRECT = re.compile(r"0x([0-9a-f]+)(?:\s.*)?$")
ARGUMENT = re.compile(r"rcx,\[(rsp|rbp)([+-]0x[0-9a-f]+)?\]$")
MEMORY = re.compile(r"(?:(BYTE|WORD|DWORD|QWORD|XMMWORD) PTR )?\[([^\]]+)\]")
STACK = re.compile(r"(rsp|rbp)([+-]0x[0-9a-f]+)?$")
WIDTH = {"BYTE": 1, "WORD": 2, "DWORD": 4, "QWORD": 8, "XMMWORD": 16}
READ_OPS = {"cmp", "test", "bt", "call", "jmp", "push"}


class Instruction(NamedTuple):
    rva: int
    size: int
    op: str
    args: str

    def target(self, image_base):
        target = DIRECT.fullmatch(self.args)
        return int(target[1], 16) - image_base if target else None


def disassemble(work, module):
    path = work / "inventory/local-only/pe" / (module["sha256"] + ".efi")
    require(sha(path.read_bytes()) == module["sha256"], f"wrong input PE: {module['id']}")
    text = subprocess.run(["objdump", "-dw", "-Mintel", str(path)], capture_output=True,
                          text=True, check=True, timeout=90).stdout
    code = {}
    for line in text.splitlines():
        match = SCAN_CODE.match(line)
        if not match:
            continue
        rva = int(match[1], 16) - module["image_base"]
        op, _, args = match[3].partition("#")[0].strip().partition(" ")
        code[rva] = Instruction(rva, len(bytes.fromhex(match[2])), op, args.strip())
    return code


def argument_offset(code, call):
    # The supported direct edge has an immediately preceding stack LEA to Win64 arg0.
    for start in range(call - 15, call):
        ins = code.get(start)
        if ins and ins.op == "lea" and ins.rva + ins.size == call:
            arg = ARGUMENT.fullmatch(ins.args)
            if arg:
                return arg[1], int(arg[2] or "0", 0)
    return None


def candidate_uses(code, call, image_base, base, offset, limit):
    queue = [call.rva + call.size]
    visited, results = set(), set()
    while queue:
        pc = queue.pop()
        ins = code.get(pc)
        if not ins or pc in visited or not call.rva < pc <= call.rva + 0x400:
            continue
        visited.add(pc)
        first = ins.args.split(",", 1)[0]
        if ins.op in {"ret", "int3", "ud2", "leave", "push", "pop"} or (
                first in {"rsp", "rbp"} and ins.op not in READ_OPS):
            continue  # Fixed frame only; do not propagate through stack changes.
        for match in MEMORY.finditer(ins.args):
            coordinate = STACK.fullmatch(match[2])
            if not coordinate or coordinate[1] != base:
                if not coordinate and match[2].startswith((base + "+", base + "-")):
                    results.add((pc, "computed", None, None))
                continue
            relative = int(coordinate[2] or "0", 0) - offset
            if not 0 <= relative < limit:
                continue
            if ins.op == "lea":
                access = "address"
            elif match.start() == 0 and ins.op not in READ_OPS:
                access = "write_or_read_modify_write"
            else:
                access = "read"
            width = WIDTH.get(match[1])
            if width is not None and relative + width > limit:
                access = "extends_past_buffer"
            results.add((pc, access, relative, width))
        if ins.op.startswith("j"):
            target = ins.target(image_base)
            if target is not None:
                queue.append(target)
        if ins.op != "jmp":
            queue.append(pc + ins.size)
    return sorted(results, key=lambda row: (row[0], row[1], row[2] or 0, row[3] or 0))


def same_store(candidate, store):
    return all(candidate.get(key) == store.get(key) for key in ("kind", "name", "guid", "size"))


def byte_spans(questions, records, store):
    spans = []
    for q in questions:
        if not q.get("varstore") or not same_store(records[q["varstore"]], store):
            continue
        if "byte_offset" in q and "width_bytes" in q:
            start = q["byte_offset"] * 8
            width = q["width_bytes"] * 8
        elif "bit_offset" in q and "width_bits" in q:
            start, width = q["bit_offset"], q["width_bits"]
        else:
            continue
        spans.append((start, start + width, q["id"], "bit_offset" in q))
    return spans


def extract_readers(tables, records, paths, additional):
    for path in paths:
        if (reader := path.get("buffer_reader_rva")) is None:
            continue
        store = next(key for key in path["records"] if key.startswith("VS:"))
        yield store, path["locations"][0]["module"], reader, path["id"]
    for store, module, rva in additional:
        require(records.get(store) in tables["varstores"], f"unknown VarStore ID: {store}")
        require(records.get(module) in tables["modules"], f"unknown PE ID: {module}")
        yield store, module, int(rva, 0), None


def analyze(work, tables, records, paths, additional):
    report = []
    code_cache = {}
    for store_id, module_id, reader, evidence in extract_readers(tables, records, paths, additional):
        store, module = records[store_id], records[module_id]
        require(module["machine"] == 0x8664 and store.get("size", 0) > 0,
                "the fixed-frame pass requires a sized store and x64 PE")
        require(store["kind"] in {"buffer", "efi_buffer"}, "the pass requires a buffer VarStore")
        if module_id not in code_cache:
            code_cache[module_id] = disassemble(work, module)
        code = code_cache[module_id]
        require(reader in code, f"reader RVA is not a decoded instruction start: {reader:#x}")
        spans = byte_spans(tables["questions"], records, store)
        calls = []
        unresolved_argument = []
        for ins in code.values():
            if ins.op != "call" or ins.target(module["image_base"]) != reader:
                continue
            arg = argument_offset(code, ins.rva)
            if arg is None:
                unresolved_argument.append(ins.rva)
                continue
            base, offset = arg
            uses = []
            for rva, access, relative, width in candidate_uses(
                    code, ins, module["image_base"], base, offset, store["size"]):
                exact, overlaps = [], []
                if relative is not None and width is not None:
                    start, end = relative * 8, (relative + width) * 8
                    exact = [q for a, b, q, bit in spans if (a, b) == (start, end) and not bit]
                    overlaps = [q for a, b, q, bit in spans if a < end and start < b
                                and ((a, b) != (start, end) or bit)]
                uses.append({"rva": rva, "kind": access, "byte_offset": relative, "width": width,
                             "exact_declared_questions": exact, "overlapping_declared_questions": overlaps})
            calls.append({"call_rva": ins.rva, "frame_base": base, "frame_offset": offset, "uses": uses})
        report.append({"module": module_id, "pe_sha256": module["sha256"], "varstore": store_id,
                       "reader_rva": reader, "reader_evidence": evidence, "calls": calls,
                       "unresolved_argument_call_rvas": unresolved_argument})
    return report


def build_report(work, tables, records, paths, additional=()):
    rows = analyze(work, tables, records, paths, additional)
    scopes = defaultdict(set)
    labels = defaultdict(set)
    seen_names = {store["name"] for store in tables["varstores"] if store.get("name")}
    guids = {store["id"]: store["guid"] for store in tables["varstores"]}
    for row in tables["xrefs"]:
        for label in row["labels"]:
            prefix, _, value = label.partition(":")
            key = value if prefix in {"utf16", "ascii"} and value in seen_names else guids.get(label)
            if key:
                scopes[key].add(row["module"])
                labels[key].add(row["id"])
    inventories = [
        {"varstore": store["id"], "name": store.get("name"), "guid": store["guid"],
         "literal_modules": sorted(scopes[store.get("name")] | scopes[store["guid"]]),
         "literal_evidence": sorted(labels[store.get("name")] | labels[store["guid"]])}
        for store in tables["varstores"]
    ]
    return {
        "status": "CANDIDATE",
        "limits": "Fixed x64 stack base after a direct call; both branch edges considered. "
                  "No reaching-store proof, type recovery, branch feasibility, callee effects or indirect dispatch. "
                  "Indexed operands may be unresolved. Exact offsets and overlaps are declaration joins.",
        "declarations": inventories, "readers": rows,
    }


def main():
    from verify_stage56_setup import load_database

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("report", type=Path)
    p.add_argument("--seed", nargs=3, action="append", default=[],
                   metavar=("VARSTORE_ID", "MODULE_ID", "READER_RVA"))
    args = p.parse_args()
    tables, records, _, paths = load_database()
    report = build_report(args.work, tables, records, paths, args.seed)
    write(args.report, report)
    print(f"Candidate scan: {len(report['declarations'])} VarStore declarations, "
          f"{len(report['readers'])} native reader seeds, "
          f"{sum(len(r['calls']) for r in report['readers'])} fixed-frame call sites.")


if __name__ == "__main__":
    main()
