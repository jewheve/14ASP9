"""Read-time joins for the single PSCN24WW setup catalog."""

from collections import defaultdict

from verify_setup_map import require

BUFFER_KINDS = {"buffer", "efi_buffer"}
REVIEWED = {"STATIC_VERIFIED", "OFFLINE_TESTED"}


def field_coordinate(question, records):
    store = records.get(question.get("varstore"))
    if not store or store["kind"] not in BUFFER_KINDS:
        return None
    if "byte_offset" in question and "width_bytes" in question:
        return (store["kind"], store["guid"], store["name"], store["size"],
                "byte", question["byte_offset"], question["width_bytes"])
    if "bit_offset" in question and "width_bits" in question:
        return (store["kind"], store["guid"], store["name"], store["size"],
                "bit", question["bit_offset"], question["width_bits"])
    return None


def field_key(coordinate):
    kind, guid, name, size, unit, offset, width = coordinate
    return f"{kind}:{guid}:{name}:{size:#x}:{unit}:{offset:#x}:{width:#x}"


def axis_sets(lifecycle):
    def fact(row, point, state="VERIFIED"):
        return any(f["checkpoint"] == point and f["state"] == state for f in row["facts"])

    def read_scope(row, scope):
        return any(f["checkpoint"] == "native_read" and f["state"] == "VERIFIED"
                   and f.get("read_scope", "FIELD") == scope for f in row["facts"])

    def substantive(row):
        return any(f["state"] != "UNKNOWN" for f in row["facts"])

    tests = {
        "scoped_visibility": lambda r: fact(r, "visibility"),
        "scoped_editability": lambda r: fact(r, "editability"),
        "full_value_domain_acceptance": lambda r: r.get("value_domain_resolved") is True
        and r.get("value_state") == "ACCEPTED" and fact(r, "validation", "ACCEPTED"),
        "scoped_validation_acceptance": lambda r: r.get("value_state") == "ACCEPTED"
        and fact(r, "validation", "ACCEPTED"),
        "verified_save_route": lambda r: fact(r, "save") or fact(r, "save", "ATTEMPTED"),
        "verified_reboot_retention": lambda r: fact(r, "retention"),
        "verified_field_read": lambda r: read_scope(r, "FIELD"),
        "verified_store_copy": lambda r: read_scope(r, "STORE_COPY"),
        "verified_application_predicates": lambda r: fact(r, "application_gate"),
        "identified_native_consumer": lambda r: bool(r.get("consumers")) and
        (fact(r, "delivery") or fact(r, "delivery", "ATTEMPTED") or read_scope(r, "FIELD")),
        "verified_board_application": lambda r: r.get("board_applicability") == "VERIFIED"
        and r.get("application_state") == "APPLIED" and fact(r, "consumer_acceptance"),
        "scoped_callback_ignore": lambda r: r.get("application_state") == "IGNORED"
        and fact(r, "application_gate"),
        "scoped_ignored_value": lambda r: r.get("application_state") == "IGNORED"
        and (fact(r, "application_gate") or fact(r, "continuing_effect")),
        "scoped_route_rejection": lambda r: r.get("value_state") == "REJECTED"
        and fact(r, "validation", "REJECTED"),
        "overwrite_evidence": lambda r: (r.get("value_state") == "OVERWRITTEN" or
                                          r.get("application_state") == "SUPERSEDED")
        and (fact(r, "continuing_effect") or fact(r, "application_gate")),
        "working_default_fallback": lambda r: r.get("value_state") == "RESET_TO_DEFAULT" and substantive(r),
        "verified_board_incompatibility": lambda r: r.get("board_applicability") == "VERIFIED"
        and r.get("application_state") == "UNSUPPORTED_ON_BOARD" and fact(r, "application_gate"),
        "with_scoped_lifecycle_evidence": substantive,
    }
    decisions = [r for r in lifecycle["decisions"] if r["status"] in REVIEWED]
    axes = {}
    for label, predicate in tests.items():
        subset = [r for r in decisions if predicate(r)]
        axes[label] = ({q for row in subset for q in row["questions"]},
                       {f for row in subset for f in row["fields"]})
    return axes


def metrics(tables, records, lifecycle):
    questions = {q["id"]: q for q in tables["questions"]}
    coordinates = {key: field_coordinate(q, records) for key, q in questions.items()}
    byte_fields = [c for c in coordinates.values() if c and c[4] == "byte"]
    bit_fields = [c for c in coordinates.values() if c and c[4] == "bit"]
    q_counts, field_counts, internal_counts = {}, {}, {}
    for label, (question_ids, internal_ids) in axis_sets(lifecycle).items():
        q_counts[f"questions_{label}" if label.startswith("with_") else f"questions_with_{label}"] = len(question_ids)
        field_counts[label] = len({coordinates[q] for q in question_ids if coordinates[q] is not None})
        internal_counts[label] = len(internal_ids)

    inherited = {key for row in tables["paths"] for key in row.get("records", []) if key in questions}
    represented = {q for row in lifecycle["decisions"] for q in row["questions"]}
    require(inherited <= represented, "Stage 55 direct question missing from lifecycle")
    return {
        "denominators": {
            "interface_inventory_records": len(tables["interfaces"]),
            "static_formset_instances": len(tables["formsets"]),
            "efi_application_pe_records": sum(m["subsystem"] == 10 for m in tables["modules"]),
            "ifr_question_records": len(questions),
            "varstore_declarations": len(tables["varstores"]),
            "questions_with_buffer_coordinates": len(byte_fields),
            "distinct_declared_buffer_coordinates": len(set(byte_fields)),
            "questions_with_bit_coordinates": len(bit_fields),
            "distinct_declared_bit_coordinates": len(set(bit_fields)),
            "runtime_unique_setting_denominator": None,
            "reviewed_internal_fields": sum(f.get("status") != "SUPERSEDED" for f in lifecycle["internal_fields"]),
        },
        "checkpoint_counts": {
            **q_counts,
            "questions_without_scoped_lifecycle_evidence": len(questions) - q_counts["questions_with_scoped_lifecycle_evidence"],
            "questions_with_direct_inherited_path": len(inherited),
            "questions_represented_in_lifecycle": len(represented),
            "inherited_open_records": len(tables["unknowns"]),
            "new_open_records": len(lifecycle["open"]),
        },
        "distinct_declared_coordinate_counts": field_counts,
        "internal_field_counts": internal_counts,
    }


def breakdown(tables, records, lifecycle, paths):
    questions = {q["id"]: q for q in tables["questions"]}
    coords = {i: field_coordinate(q, records) for i, q in questions.items()}
    axes = axis_sets(lifecycle)

    def summarize(question_ids, internal_ids, open_ids, scope_axes=axes):
        def fields(ids):
            return len({coords[q] for q in ids if coords[q] is not None})

        return {
            "question_records": len(question_ids),
            "distinct_declared_coordinates": fields(question_ids),
            "runtime_unique_settings": None,
            "question_records_without_scoped_evidence": len(question_ids - scope_axes["with_scoped_lifecycle_evidence"][0]),
            "open_record_ids": sorted(open_ids),
            "questions_by_axis": {label: len(question_ids & q) for label, (q, _) in scope_axes.items()},
            "coordinates_by_axis": {label: fields(question_ids & q) for label, (q, _) in scope_axes.items()},
            "internal_fields_by_axis": {label: len(internal_ids & f) for label, (_, f) in scope_axes.items()},
        }

    def related_open(evidence):
        return {item["id"] for item in tables["unknowns"] + lifecycle["open"]
                if evidence.intersection(item.get("related", []))} | {
                    issue for key in evidence for issue in records[key].get("open", [])}

    stores = {}
    for store in tables["varstores"]:
        identifier = store["id"]
        ids = {q for q, row in questions.items() if row.get("varstore") == identifier}
        internals = {f["id"] for f in lifecycle["internal_fields"] if f.get("variable") == identifier
                     and f.get("status") != "SUPERSEDED"}
        relevant = {p["id"] for p in paths if {identifier, *ids}.intersection(p.get("records", []))}
        stores[identifier] = {"name": store.get("name"), "guid": store["guid"],
                              **summarize(ids, internals, related_open({identifier, *relevant, *ids}))}

    subsystems = defaultdict(set)
    for path in paths:
        for tag in path.get("subsystems", []):
            subsystems[tag].add(path["id"])
    groups = {}
    for tag, ids in sorted(subsystems.items()):
        scoped = [r for r in lifecycle["decisions"] if ids.intersection(r["evidence"])]
        q_ids = {q for p in ids for q in records[p].get("records", []) if q in questions}
        q_ids.update(q for row in scoped for q in row["questions"])
        internal_ids = {f for row in scoped for f in row["fields"]}
        groups[tag] = {"paths": sorted(ids), **summarize(q_ids, internal_ids, related_open(ids | q_ids),
                                                        axis_sets({"decisions": scoped}))}
    return {"by_varstore_declaration": stores,
            "by_tagged_path_subsystem": groups,
            "subsystem_scope": "Questions linked to explicitly tagged paths. Sections can overlap. Whole subsystem denominators are unknown."}


def related_paths(item, tables, paths, decisions):
    identifier = item["id"]
    direct = [r["id"] for r in paths if identifier in r.get("records", [])]
    scoped = [key for row in decisions for key in row["evidence"]]
    formset = item.get("formset")
    interfaces = [r for r in tables["interfaces"] if formset and r.get("formset") == formset]
    interface = [key for r in interfaces for column in ("registration_paths", "relevant_paths", "removal_path")
                 for key in r.get(column, [])]
    store = item.get("varstore")
    store_paths = [r["id"] for r in paths if store and store in r.get("records", [])]
    variable = [r["id"] for r in tables["runtime-variables"] if r["id"] == item.get("variable")
                or (store and (store == r.get("varstore") or store in r.get("related_stores", [])
                               or store in r.get("inputs", [])))]
    return interfaces, {
        "direct": sorted(set(direct)),
        "decision_evidence": sorted(set(scoped)),
        "interface_context": sorted(set(interface)),
        "storage_context": sorted(set(store_paths)),
        "runtime_variable_context": variable,
    }


def query(identifier, tables, records, lifecycle, paths):
    item = records.get(identifier)
    questions = {q["id"] for q in tables["questions"]}
    fields = {r["id"] for r in lifecycle["internal_fields"]}
    if identifier not in questions | fields:
        raise ValueError(f"unknown question or internal field {identifier}")
    decisions = [r for r in lifecycle["decisions"] if identifier in r["questions"] or identifier in r["fields"]]
    interfaces, links = related_paths(item, tables, paths, decisions)
    decision_ids = {r["id"] for r in decisions}
    evidence_ids = {key for values in links.values() for key in values}
    evidence_ids.update(key for row in decisions for key in row.get("related", []))
    if "proof" in item:
        evidence_ids.add(item["proof"])
    for key in links["runtime_variable_context"]:
        variable = records[key]
        evidence_ids.update(ref for column in ("known_readers", "known_writers", "observations")
                            for ref in variable.get(column, []))
    context_ids = evidence_ids | decision_ids | {identifier, *(r["id"] for r in interfaces)}
    if item.get("varstore"):
        context_ids.add(item["varstore"])
    condition_ids = set(item.get("conditions", []))
    condition_ids.update(key for column in ("options", "defaults") for element in item.get(column, [])
                         for key in element.get("conditions", []))
    for column in ("form", "formset", "varstore"):
        condition_ids.update(records.get(item.get(column), {}).get("conditions", []))
    condition_ids.update(r["id"] for r in tables["conditions"] if r.get("question") == identifier)
    observations = [r for r in tables["observations"] if context_ids.intersection(r.get("related", []))]
    observation_roles = {
        r["id"]: "direct" if (r["id"] in evidence_ids or
                              {identifier, *links["direct"], *links["runtime_variable_context"]}
                              .intersection(r.get("related", []))) else "context"
        for r in observations
    }
    unknown_ids = {key for ref in context_ids for key in records[ref].get("open", [])}
    unknowns = [r for r in tables["unknowns"] + lifecycle["open"]
                if r["id"] in unknown_ids or context_ids.intersection(r.get("related", []))]
    dependencies = [e for e in lifecycle["dependencies"] if
                    context_ids.intersection((e["producer"], e["consumer"]))]
    coordinate = field_coordinate(item, records)
    return {
        "item": item,
        "form": records.get(item.get("form")),
        "formset": records.get(item.get("formset")),
        "containing_interfaces": interfaces,
        "declared_storage": records.get(item.get("varstore") or item.get("variable")),
        "declared_coordinate": field_key(coordinate) if coordinate else None,
        "ifr_conditions": [records[key] for key in sorted(condition_ids)],
        "unscoped_checkpoints": {point: "STATIC_VERIFIED" if point == "presence" else "UNKNOWN"
                                 for point in lifecycle["checkpoints"]},
        "unscoped_axes": {axis: "UNKNOWN" for axis in ("visibility", "value", "application")},
        "scope_reviews": [r for r in tables.get("scope_reviews", []) if identifier in r["questions"]],
        "scoped_decisions": decisions,
        "evidence_roles": links,
        "evidence": {key: records[key] for key in sorted(evidence_ids)},
        "observations": observations,
        "observation_roles": observation_roles,
        "dependencies": dependencies,
        "open": unknowns,
    }


def reverse_lookup(kind, key, tables, records, lifecycle, paths):
    wanted = key.casefold()
    declared, scoped, candidates, matched = set(), set(), set(), set()
    questions = {q["id"] for q in tables["questions"]}
    groups = defaultdict(set)
    for q in tables["questions"]:
        groups[q.get("varstore")].add(q["id"])

    if kind == "variable":
        names = {wanted}
        access_stores = set()
        for row in tables["runtime-variables"]:
            if not any(str(row.get(k, "")).casefold() == wanted for k in ("id", "name", "guid")):
                continue
            matched.add(row["id"])
            ids = set(row.get("related_stores", []))
            if row.get("varstore"):
                ids.add(row["varstore"])
            access_stores.update(ids | {row["id"]})
            ids.update(row.get("inputs", []))
            names.update(records[i]["name"].casefold() for i in ids if records[i].get("name"))
            matched.update(ids)
        for row in tables["varstores"]:
            if any(str(row.get(k, "")).casefold() in names for k in ("id", "name", "guid")):
                matched.add(row["id"])
            if any(str(row.get(k, "")).casefold() == wanted for k in ("id", "name", "guid")):
                access_stores.add(row["id"])
        for identifier in matched:
            declared.update(groups[identifier])
        for xref in tables["xrefs"]:
            if names.intersection(label.partition(":")[2].casefold() for label in xref["labels"]):
                candidates.add(xref["id"])
    elif kind == "field":
        for q in tables["questions"]:
            coordinate = field_coordinate(q, records)
            if coordinate and field_key(coordinate).casefold() == wanted:
                declared.add(q["id"])
        matched.update(r["id"] for r in lifecycle["internal_fields"] if r["id"].casefold() == wanted)
    elif kind == "module":
        for module in tables["modules"]:
            if any(module.get(k) and module[k].casefold() == wanted for k in ("id", "name", "sha256")):
                matched.add(module["id"])
        formsets = {r.get("formset") for r in tables["interfaces"] if r.get("module") in matched}
        declared.update(q["id"] for q in tables["questions"] if q["formset"] in formsets)
        candidates.update(r["id"] for r in tables["xrefs"] if r["module"] in matched)
    elif kind == "pcd":
        matched.update(r["id"] for r in tables["runtime-variables"] if "token" in r and
                       wanted in {r["id"].casefold(), f'{r["guid"]}:{r["token"]:#x}'})
    elif kind == "formset":
        matched.update(r["id"] for r in tables["formsets"] if wanted in {r["id"].casefold(), r["guid"]})
        declared.update(q["id"] for q in tables["questions"] if q.get("formset") in matched)
    elif kind == "question" and key in questions:
        declared.add(key)
        matched.add(key)

    path_ids = {r["id"] for r in paths if matched.intersection(r.get("records", []))
                or (kind == "module" and any(p["module"] in matched for p in r["locations"]))}
    if kind in {"protocol", "hob", "endpoint"}:
        field = {"protocol": "protocols", "hob": "hobs", "endpoint": "hardware_endpoints"}[kind]
        path_ids.update(r["id"] for r in paths if any(tag.casefold() == wanted for tag in r.get(field, [])))
    elif kind == "function":
        path_ids.update(r["id"] for r in paths if any(
            f'{f["module"]}@{f["rva"]:#x}'.casefold() == wanted for f in r.get("functions", [])))
    for identifier in matched:
        path_ids.update(key for column in ("known_readers", "known_writers")
                        for key in records[identifier].get(column, []))
    pcd_fields = {path["id"]: {row["question"] for row in path["field_to_pcd"] if row["pcd"] in matched}
                  for path in paths if "field_to_pcd" in path} if kind == "pcd" else {}
    for row in lifecycle["decisions"]:
        labels = row.get("consumers" if kind == "consumer" else "pcds", []) if kind in {"consumer", "pcd"} else []
        mapped_paths = path_ids.intersection(row["evidence"], pcd_fields)
        if kind in {"field", "formset", "question"} and declared.intersection(row["questions"]):
            scoped.update(declared.intersection(row["questions"]))
        elif mapped_paths:
            selected = set.union(*(pcd_fields[path] for path in mapped_paths)).intersection(row["questions"])
            if not selected:
                continue
            scoped.update(selected)
        elif not (any(label.casefold() == wanted for label in labels) or
                  matched.intersection(row["fields"]) or
                  path_ids.intersection(row["evidence"]) and kind in {
                      "module", "variable", "pcd", "function", "protocol", "hob", "endpoint"}):
            continue
        else:
            scoped.update(row["questions"])
        matched.add(row["id"])
    for identifier in path_ids:
        scoped.update(pcd_fields.get(identifier, questions.intersection(records[identifier].get("records", []))))
    matched_decisions = [r for r in lifecycle["decisions"] if r["id"] in matched]
    path_ids.update(i for r in matched_decisions for i in r["evidence"] if i.startswith(("S55-", "S56-")))

    result = {"kind": kind, "key": key, "matched_records": sorted(matched),
              "declared_question_ids": sorted(declared), "reviewed_path_question_ids": sorted(scoped),
              "related_path_ids": sorted(path_ids), "literal_candidate_ids": sorted(candidates)}
    result["scope_reviews"] = [
        r for r in tables.get("scope_reviews", [])
        if (declared | scoped).intersection(r["questions"])
        or (kind == "function" and any(f'{r["module"]}@{pc:#x}'.casefold() == wanted
                                      for pc in r["function_rvas"]))
    ]
    if kind in {"variable", "module", "function"}:
        result["verified_variable_access"] = [
            dict(access, path=path["id"]) for path in paths if path["id"] in path_ids
            for access in path.get("variable_access", [])
            if (kind != "variable" or access["store"] in access_stores)
            and (kind != "module" or access["module"] in matched)
        ]
    return result
