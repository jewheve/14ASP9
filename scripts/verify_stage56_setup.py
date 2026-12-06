#!/usr/bin/env python3
"""Join the PSCN24WW setup evidence, replay native windows and query a lifecycle."""
import argparse
import json
from pathlib import Path
import re
import subprocess

from setup_ifr_map import read, sha, write
from verify_setup_map import check_database, decode_windows, require

ROOT = Path(__file__).resolve().parents[1]
DATABASE = ROOT / "evidence/setup"
EVIDENCE_STATES = {"STATIC_VERIFIED", "OFFLINE_TESTED", "OWNER_REPORTED", "INFERRED", "UNKNOWN"}
FACT_STATES = {"VERIFIED", "ATTEMPTED", "ACCEPTED", "REJECTED", "UNKNOWN"}
FIXTURES = {
    "bds": ("PE:decoded-main:13ac30", 56),
    "delay": ("PE:decoded-main:3c29f8", 36),
    "raid": ("PE:decoded-main:e06440", 46),
    "pbs": ("PE:decoded-main:13ac30", 53),
}


def load_database():
    tables, records = check_database(DATABASE)
    lifecycle = read(DATABASE / "lifecycle.json")
    paths = read(DATABASE / "paths-stage56.json")
    apps = read(DATABASE / "app-interfaces.json")
    supplements = paths + apps + lifecycle["internal_fields"] + lifecycle["decisions"] + lifecycle["open"]
    for row in supplements:
        require(row["id"] not in records, f"duplicate record {row['id']}")
        records[row["id"]] = row
    for row in supplements:
        for key in ("records", "related", "open", "evidence", "entry_paths"):
            for link in row.get(key, []):
                require(link in records, f"invalid {key} in {row['id']}")
    expected_apps = {m["id"] for m in tables["modules"] if m["subsystem"] == 10}
    for app in apps:
        module = records[app["module"]]
        ffs = records[app["ffs"]]
        require(module["ffs_guid"] == ffs["guid"] and ffs["type"] == 9, "application FFS identity")
        if app["baseline_interface"] is not None:
            require(records[app["baseline_interface"]]["module"] == module["id"], "application baseline join")
    require({app["module"] for app in apps} == expected_apps and len(apps) == len(expected_apps),
            "application inventory mismatch")
    for path in paths:
        require(path["status"] in EVIDENCE_STATES, f"invalid path status in {path['id']}")
        require(all(l["module"] in records for l in path["locations"]), "unknown path module")
    questions = {q["id"] for q in tables["questions"]}
    fields = {row["id"] for row in lifecycle["internal_fields"]}
    for field in lifecycle["internal_fields"]:
        require(field["variable"] in records and field["proof"] in records, "unbound native field")
        require(field["byte_offset"] >= 0 and field["width_bytes"] > 0, "invalid native byte range")
    for row in lifecycle["decisions"]:
        require(set(row["questions"]) <= questions and set(row["fields"]) <= fields,
                f"unbound lifecycle record {row['id']}")
        require(row["status"] in EVIDENCE_STATES and row["scope"] and row["evidence"],
                f"unscoped lifecycle claim {row['id']}")
        for axis in ("visibility", "value", "application"):
            require(row.get(axis + "_state", "UNKNOWN") in lifecycle[axis + "_states"],
                    f"unknown {axis} state in {row['id']}")
        points = [fact["checkpoint"] for fact in row["facts"]]
        require(len(set(points)) == len(points) and set(points) <= set(lifecycle["checkpoints"]),
                f"invalid lifecycle checkpoints in {row['id']}")
        require(all(fact["state"] in FACT_STATES and fact["detail"] for fact in row["facts"]),
                f"invalid lifecycle state in {row['id']}")
        if row.get("application_state") == "APPLIED":
            require(any(f["checkpoint"] == "consumer_acceptance" and f["state"] == "VERIFIED"
                        for f in row["facts"]),
                    f"application claim needs consumer evidence in {row['id']}")
    for edge in lifecycle["dependencies"]:
        require(edge["producer"] in records and edge["consumer"] in records, "unknown dependency edge")
    return tables, records, lifecycle, paths


def field_coordinate(question, records):
    store = records.get(question.get("varstore"))
    if not store or store["kind"] not in {"buffer", "efi_buffer"} or "byte_offset" not in question:
        return None
    # This groups declaration coordinates. Runtime buffer aliases need separate proof.
    return (store["kind"], store["guid"], store["name"], store["size"],
            question["byte_offset"], question["width_bytes"])


def metrics(tables, records, lifecycle):
    coordinates = [field_coordinate(q, records) for q in tables["questions"]]
    decisions = lifecycle["decisions"]

    def question_count(predicate):
        return len({q for row in decisions if predicate(row) for q in row["questions"]})

    return {
        "denominators": {
            "interface_inventory_records": len(tables["interfaces"]),
            "static_formset_instances": len(tables["formsets"]),
            "efi_application_pe_records": sum(m["subsystem"] == 10 for m in tables["modules"]),
            "ifr_question_records": len(coordinates),
            "varstore_declarations": len(tables["varstores"]),
            "questions_with_buffer_coordinates": sum(c is not None for c in coordinates),
            "distinct_declared_buffer_coordinates": len({c for c in coordinates if c is not None}),
            "runtime_unique_setting_denominator": None,
            "reviewed_internal_fields_this_checkpoint": len(lifecycle["internal_fields"]),
        },
        "checkpoint_counts": {
            "questions_with_scoped_route_rejection": question_count(lambda row: row.get("value_state") == "REJECTED"),
            "questions_with_verified_field_read": question_count(lambda row: any(
                f["checkpoint"] == "native_read" and f["state"] == "VERIFIED"
                and f.get("read_scope", "FIELD") == "FIELD" for f in row["facts"])),
            "questions_with_verified_store_copy": question_count(lambda row: any(
                f["checkpoint"] == "native_read" and f["state"] == "VERIFIED"
                and f.get("read_scope") == "STORE_COPY" for f in row["facts"])),
            "questions_with_scoped_callback_ignore": question_count(lambda row: row.get("application_state") == "IGNORED"),
            "questions_with_full_value_domain_acceptance": question_count(
                lambda row: row.get("value_domain_resolved") is True and row.get("value_state") == "ACCEPTED"),
            "questions_with_verified_board_application": question_count(
                lambda row: row.get("board_applicability") == "VERIFIED" and row.get("application_state") == "APPLIED"),
            "questions_with_verified_board_incompatibility": question_count(
                lambda row: row.get("application_state") == "UNSUPPORTED_ON_BOARD"),
            "questions_with_overwrite_evidence": question_count(
                lambda row: row.get("value_state") == "OVERWRITTEN" or row.get("application_state") == "SUPERSEDED"),
            "questions_with_verified_application_predicates": question_count(lambda row: any(
                f["checkpoint"] == "application_gate" and f["state"] == "VERIFIED" for f in row["facts"])),
            "questions_with_working_default_fallback": question_count(
                lambda row: row.get("value_state") == "RESET_TO_DEFAULT"),
            "questions_with_scoped_visibility": question_count(
                lambda row: row.get("visibility_state", "UNKNOWN") != "UNKNOWN"),
            "inherited_open_records": len(tables["unknowns"]),
            "new_open_records": len(lifecycle["open"]),
        },
    }


def query(identifier, tables, records, lifecycle):
    item = records.get(identifier)
    if item is None or not (item in tables["questions"] or item in lifecycle["internal_fields"]):
        raise ValueError(f"unknown question or internal field {identifier}")
    checkpoint_states = {point: "UNKNOWN" for point in lifecycle["checkpoints"]}
    checkpoint_states["presence"] = "STATIC_VERIFIED"
    formset = item.get("formset")
    return {
        "item": item,
        "declared_storage": records.get(item.get("varstore") or item.get("variable")),
        "containing_interface": next((interface for interface in tables["interfaces"]
                                      if formset is not None and interface["formset"] == formset), None),
        "unscoped_checkpoints": checkpoint_states,
        "unscoped_axes": {axis: "UNKNOWN" for axis in ("visibility", "value", "application")},
        "scoped_decisions": [row for row in lifecycle["decisions"]
                             if identifier in row["questions"] or identifier in row["fields"]],
        "related_baseline_paths": [row["id"] for row in tables["paths"] if identifier in row.get("records", [])],
    }


def pcode(work, records, headless, rea_scripts, output):
    projects = output.with_suffix(".projects")
    projects.mkdir()
    seed = projects / "raid-seeds.tsv"
    seed.write_text("0x30a3c\tfunction\n0x30a60\tfunction\n0x30a84\tfunction\n")
    results = {}
    for scope, (key, count) in FIXTURES.items():
        module = records[key]
        path = work / "inventory/local-only/pe" / (module["sha256"] + ".efi")
        require(sha(path.read_bytes()) == module["sha256"], "wrong p-code input")
        args = [str(headless), str(projects), scope, "-import", str(path), "-readOnly", "-noanalysis",
                "-max-cpu", "2", "-scriptPath", f"{rea_scripts};{ROOT / 'scripts'}"]
        if scope == "raid":
            args.extend(["-preScript", "ReaGhidraApplySeeds.java", str(seed)])
        args.extend(["-postScript", "Stage56DecisionAudit.java", scope])
        proc = subprocess.run(args, check=True, capture_output=True, text=True, timeout=240)
        (projects / f"{scope}.log").write_text(proc.stdout + proc.stderr)
        match = re.findall(rf"STAGE56_DECISIONS {scope} (\d+)\b", proc.stdout)
        require(match == [str(count)], f"p-code fixture failed for {scope}; see {scope}.log")
        results[scope] = {"module": key, "input_sha256": module["sha256"], "fixtures": count}
        if scope == "raid":
            seed_report = re.search(r"REA seeds applied: (\{[^\n]+\})", proc.stdout)
            require(seed_report is not None, "missing REA seed adapter result")
            data = json.loads(seed_report[1])
            require(data["sha256"] == sha(seed.read_bytes()) and data["function_created"] == 3,
                    "expected all three Config Access entries to be seeded")
            results[scope]["rea_seed_report"] = data
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--question", help="exact IFR question or internal field ID")
    parser.add_argument("--metrics", action="store_true")
    parser.add_argument("--work", type=Path)
    parser.add_argument("--llvm-library", type=Path)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--headless", type=Path)
    parser.add_argument("--rea-ghidra-scripts", type=Path)
    args = parser.parse_args()
    tables, records, lifecycle, paths = load_database()
    if args.question is not None:
        print(json.dumps(query(args.question, tables, records, lifecycle), indent=2))
        return
    counts = metrics(tables, records, lifecycle)
    if args.metrics:
        print(json.dumps(counts, indent=2))
        return
    if not all((args.work, args.llvm_library, args.report)):
        parser.error("provide --work, --llvm-library and --report or use --question or --metrics")
    if bool(args.headless) != bool(args.rea_ghidra_scripts):
        parser.error("--headless and --rea-ghidra-scripts are required together")
    work = args.work.resolve()
    inventory = read(DATABASE / "inventory.json")
    require(sha((work / "decoded-main.bin").read_bytes()) == inventory["streams"]["decoded-main"]["sha256"],
            "wrong decoded stream")
    audit = decode_windows(work, paths, records, args.llvm_library.resolve())
    report = {"status": "OFFLINE_TESTED", "path_audit": audit, "metrics": counts,
              "bounded_pcode": {"status": "NOT_RUN"}}
    if args.headless:
        report["bounded_pcode"] = {"status": "OFFLINE_TESTED",
                                   "scopes": pcode(work, records, args.headless.resolve(),
                                                   args.rea_ghidra_scripts.resolve(), args.report.resolve())}
    write(args.report, report)
    total = sum(len(location["ranges"]) for path in audit for location in path["locations"])
    print(f"Stage 56 checked {len(audit)} native paths across {total} instruction windows.")


if __name__ == "__main__":
    main()
