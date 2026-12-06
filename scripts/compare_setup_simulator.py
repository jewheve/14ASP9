#!/usr/bin/env python3
"""Join a public Lenovo simulator profile to local setup declarations by prompt."""

import argparse
import hashlib
import json
from pathlib import Path


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def name_key(text):
    return " ".join(text.split()).casefold()


def menu_rows(rows, parents=()):
    for row in rows:
        route = (*parents, row["name"])
        yield route, row
        if row["type"] == "nestedList":
            yield from menu_rows(row["value"], route)


def joins(database, catalog, profile, model, section, selected):
    identity = [r for r in read(catalog) if r["name"] == model]
    if len(identity) != 1 or not identity[0]["graphic"]:
        raise ValueError("model is not uniquely listed as a graphical simulator")
    data = read(profile)
    menu = list(menu_rows(data["data"]))
    by_index = {tuple(r["index"]): route for route, r in menu}
    if len(by_index) != len(menu):
        raise ValueError("duplicate simulator row index")
    formsets = [r["id"] for r in read(database / "formsets.json")
                if name_key(r.get("title") or "") == name_key(section)]
    if len(formsets) != 1:
        raise ValueError("the firmware section must select one FormSet")
    conditions = {r["id"]: r for r in read(database / "conditions.json")}
    questions = {}
    for row in read(database / "questions.json"):
        if row["formset"] == formsets[0] and row.get("prompt"):
            questions.setdefault(name_key(row["prompt"]), []).append(row)
    section_rows = [(route, row) for route, row in menu
                    if len(route) > 1 and name_key(route[0]) == name_key(section)]
    if not section_rows:
        raise ValueError("no simulator rows match the selected section")
    details = []
    counts = {"unique_prompt_match": 0, "ambiguous_prompt_match": 0, "no_prompt_match": 0}
    for route, row in section_rows:
        key = name_key(route[-1])
        matches = questions.get(key, [])
        if len(matches) != 1:
            counts["ambiguous_prompt_match" if matches else "no_prompt_match"] += 1
            continue
        counts["unique_prompt_match"] += 1
        if key not in selected:
            continue
        question = matches[0]
        scopes = [conditions[i] for i in question["conditions"]]
        always_suppressed = any(c["kind"] == "SuppressIf"
                                and [op[1] for op in c["expression"]] == ["True"] for c in scopes)
        details.append({
            "question": question["id"], "reference_path": route,
            "reference_initial_hidden": row["hidden"], "reference_initial_disabled": row["disabled"],
            "reference_initial_selection": row.get("selected"),
            "reference_dependency_paths": [by_index[tuple(d["index"])] for d in row.get("depends", [])],
            "firmware_ifr_condition_ids": [c["id"] for c in scopes],
            "firmware_ifr_unconditional_suppress": always_suppressed,
        })
    if len(details) != len(selected) or {name_key(r["reference_path"][-1]) for r in details} != selected:
        raise ValueError("a requested comparison does not have a unique prompt match")
    information = {route[-1]: row["value"] for route, row in menu
                   if len(route) == 2 and name_key(route[0]) == "information"
                   and route[-1] in {"Product Name", "BIOS Version", "EC Version"}}
    return {
        "status": "DOCUMENTARY_REFERENCE",
        "scope": "Exact normalized prompt joins within one named FormSet. The simulator documents the model.",
        "model": identity[0], "catalog_sha256": sha256(catalog), "profile_sha256": sha256(profile),
        "top_level_tabs": [route[0] for route, _ in menu if len(route) == 1],
        "profile_product_name": information.pop("Product Name", None),
        "profile_version_labels": information,
        "section": section, "section_row_count": len(section_rows), "matched_firmware_formset": formsets[0],
        "prompt_match_counts": counts, "selected_comparisons": details,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("catalog", type=Path, help="Lenovo public model catalog JSON")
    parser.add_argument("profile", type=Path, help="Lenovo public graphical model JSON")
    parser.add_argument("--model", required=True)
    parser.add_argument("--section", required=True)
    parser.add_argument("--prompt", action="append", required=True, help="exact prompt to report, repeatable")
    parser.add_argument("--database", type=Path, default=Path(__file__).resolve().parents[1] / "evidence/setup")
    arguments = parser.parse_args()
    print(json.dumps(joins(arguments.database, arguments.catalog, arguments.profile, arguments.model,
                           arguments.section, {name_key(p) for p in arguments.prompt}), indent=2))


if __name__ == "__main__":
    main()
