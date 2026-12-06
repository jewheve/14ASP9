#!/usr/bin/env python3
"""Build queryable Stage 57 candidate indexes from the committed setup database.

All binary inputs are read from a pinned, local-only prepare_handoff inventory.
Results are structural candidates; this script does not decide interface
visibility, firmware service identity, or hardware application of a setting.
"""

import argparse
from collections import Counter, defaultdict
import gzip
import hashlib
import json
from pathlib import Path
import re
from uuid import UUID

from setup_ifr_map import write
from setup_pcode_flow import load_pcode
from setup_store_inventory import survey
from verify_stage56_setup import load_database


ROOT = Path(__file__).resolve().parents[1]
PROTOCOL_API_NAMES = (
    "InstallProtocolInterface", "InstallMultipleProtocolInterfaces",
    "ReinstallProtocolInterface", "LocateProtocol", "OpenProtocol",
    "HandleProtocol", "RegisterProtocolNotify", "InstallPpi", "LocatePpi",
    "NotifyPpi", "SmmInstallProtocolInterface", "SmmLocateProtocol",
    "SmmRegisterProtocolNotify", "SmiHandlerRegister", "CreateEvent",
    "CreateEventEx", "RegisterForEvent", "SendForm", "BrowserCallback",
    "LoadImage", "StartImage", "LoadFile", "LoadFile2", "SetupMenuService",
    "MonitorKeyDxe", "CrbItem", "MfgMode", "LBLDESP", "PrePostHotkey", "Novo",
)
KNOWN_IFR_OPERATORS = {
    "True", "False", "EqIdVal", "EqIdId", "EqIdList", "QuestionRef1",
    "QuestionRef2", "RuleRef", "Get", "Set", "ToString", "ToUpper",
    "ToLower", "Mid", "Find", "Token", "StringRef1", "StringRef2",
    "SetQuestion", "Read", "Write", "Equal", "NotEqual", "GreaterThan",
    "GreaterEqual", "LessThan", "LessEqual", "BitwiseAnd", "BitwiseOr",
    "BitwiseNot", "LogicalAnd", "LogicalOr", "LogicalNot", "ShiftLeft",
    "ShiftRight", "Add", "Subtract", "Multiply", "Divide", "Modulo",
    "Conditional", "Length", "Match", "Dup", "This", "Uint8", "Uint16",
    "Uint32", "Uint64", "StringRef", "DevicePath", "End", "Or", "And",
    "Not", "Equal", "NotEqual", "GreaterThan", "GreaterEqual", "LessThan",
    "LessEqual", "BitwiseAnd", "BitwiseOr", "BitwiseNot", "QuestionRef",
    "RuleRef", "Map", "Range", "Undefined", "Version", "Security",
    "Match2", "StringRef3", "Get", "Set", "Read", "Write", "ToBoolean",
}


def digest(value):
    return hashlib.sha256(value).hexdigest()


def canonical_id(prefix, value, length=16):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return prefix + digest(raw.encode())[:length]


def guid_le(value):
    try:
        parsed = UUID(value)
    except (ValueError, TypeError, AttributeError):
        return None
    return parsed.bytes_le if parsed.int else None


def module_phase(module):
    name = module.get("name") or ""
    match = re.search(r"(?:^|[-_ ])(PEI|DXE|SMM|BDS|SEC|MM)(?:$|[-_ ])", name, re.I)
    if match:
        return {"hint": match.group(1).upper(), "source": "module_name_suffix_or_token",
                "status": "CANDIDATE"}
    for suffix in ("Pei", "Dxe", "Smm", "Bds", "Mm"):
        if name.endswith(suffix):
            return {"hint": suffix.upper(), "source": "module_name_suffix",
                    "status": "CANDIDATE"}
    return {"hint": None, "source": None, "status": "UNRESOLVED"}


def section_for_offset(module, offset):
    for section in module.get("sections", []):
        start = section.get("file_offset")
        size = section.get("raw_size", 0)
        if start is not None and size and start <= offset < start + size:
            return section
    return None


def source_refs(tables):
    modules = {row["id"]: row for row in tables["modules"]}
    catalog = defaultdict(lambda: {"roles": set(), "xref_rows": [], "depex_rows": [],
                                   "formsets": [], "varstores": [], "runtime_variables": []})
    for row in tables.get("xrefs", []):
        for label in row.get("labels", []):
            if not label.startswith("protocol:"):
                continue
            catalog[label.removeprefix("protocol:")]["roles"].add("prior_protocol_xref")
            catalog[label.removeprefix("protocol:")]["xref_rows"].append(row)
    guid_roles = defaultdict(set)
    for row in tables.get("depex", []):
        for item in row.get("postfix", []):
            if guid_le(item):
                guid_roles[item].add("depex_guid")
                catalog[item]["depex_rows"].append(row)
    for row in tables.get("formsets", []):
        for value in [row.get("guid"), *row.get("class_guids", [])]:
            if guid_le(value):
                guid_roles[value].add("hii_formset_or_class_guid")
                catalog[value]["formsets"].append(row)
    for row in tables.get("varstores", []):
        if guid_le(row.get("guid")):
            guid_roles[row["guid"]].add("declared_varstore_guid")
            catalog[row["guid"]]["varstores"].append(row)
    for row in tables.get("runtime-variables", []):
        if guid_le(row.get("guid")):
            guid_roles[row["guid"]].add("runtime_variable_guid")
            catalog[row["guid"]]["runtime_variables"].append(row)

    # Resolve exact GUID bytes from previously indexed protocol xrefs, without
    # promoting their source instruction to an Install/Locate service call.
    protocol_guids = defaultdict(set)
    for protocol, bucket in catalog.items():
        if not bucket["xref_rows"]:
            continue
        for xref in bucket["xref_rows"]:
            module = modules[xref["module"]]
            off = xref.get("pe_offset")
            if off is None:
                continue
            # The exact bytes are read by build_protocol_index after paths exist.
            protocol_guids[protocol].add((module["id"], int(off), xref.get("rva")))
    return modules, catalog, guid_roles, protocol_guids


def build_guid_index(work, tables, output_dir):
    modules, catalog, guid_roles, protocol_xrefs = source_refs(tables)
    pe_root = work / "inventory/local-only/pe"
    prot_by_guid = defaultdict(set)
    xref_bytes = {}
    for protocol, locators in protocol_xrefs.items():
        for module_id, off, _ in locators:
            module = modules[module_id]
            path = pe_root / (module["sha256"] + ".efi")
            binary = path.read_bytes()
            if len(binary) < off + 16:
                continue
            raw = binary[off:off + 16]
            value = str(UUID(bytes_le=raw))
            prot_by_guid[value].add(protocol)
            xref_bytes[(module_id, off)] = value

    # Replace symbolic protocol labels with their exact byte-resolved GUIDs.
    for protocol, locators in protocol_xrefs.items():
        for module_id, off, _ in locators:
            value = xref_bytes.get((module_id, off))
            if value:
                catalog[protocol]["roles"].add("guid_resolved_from_prior_xref")
                guid_roles[value].add("protocol_xref:" + protocol)
                catalog[value]["roles"].add("protocol_guid")

    pattern_info = {}
    for guid, roles in guid_roles.items():
        raw = guid_le(guid)
        if raw:
            pattern_info[guid] = {"bytes": raw, "roles": sorted(roles),
                                  "protocol_names": sorted(prot_by_guid.get(guid, set()))}

    occurrences_by_guid = defaultdict(list)
    scanned = 0
    failures = []
    for module in tables["modules"]:
        path = pe_root / (module["sha256"] + ".efi")
        try:
            binary = path.read_bytes()
            if len(binary) != module["length"] or digest(binary) != module["sha256"]:
                failures.append({"module": module["id"], "reason": "size_or_sha256_mismatch"})
                continue
        except OSError as error:
            failures.append({"module": module["id"], "reason": "input_unavailable",
                             "error": type(error).__name__})
            continue
        scanned += 1
        for guid, info in pattern_info.items():
            raw = info["bytes"]
            start = 0
            hits = []
            while (offset := binary.find(raw, start)) >= 0:
                section = section_for_offset(module, offset)
                if section is not None:
                    hits.append({"rva": section["rva"] + offset - section["file_offset"],
                                 "pe_offset": offset, "section": section.get("name", ""),
                                 "executable": bool(section.get("executable"))})
                start = offset + 1
            if hits:
                occurrences_by_guid[guid].append({"module": module["id"],
                                                   "module_name": module.get("name"),
                                                   "sha256": module["sha256"],
                                                   "machine": module.get("machine"),
                                                   "architecture": "x86_64" if module.get("machine") == 0x8664 else
                                                   "ia32" if module.get("machine") == 0x14c else "unknown",
                                                   "phase_hint": module_phase(module),
                                                   "occurrences": hits})

    guid_rows = []
    protocol_rows = []
    for guid in sorted(pattern_info):
        info = pattern_info[guid]
        refs = occurrences_by_guid.get(guid, [])
        depex = [{"id": d["id"], "module_name": d.get("name"), "stream": d.get("stream"),
                  "kind": d.get("kind"), "postfix": d.get("postfix", [])}
                 for d in catalog[guid]["depex_rows"]]
        xrefs = []
        for protocol in sorted(info["protocol_names"]):
            for xref in catalog[protocol]["xref_rows"]:
                xrefs.append({"protocol_name": protocol, "id": xref["id"],
                              "module": xref["module"], "rva": xref.get("rva"),
                              "pe_offset": xref.get("pe_offset"),
                              "instruction_xrefs": [{"rva": ins[0], "end_rva": ins[1],
                                                     "kind": ins[2]}
                                                    for ins in xref.get("instructions", [])]})
        guid_rows.append({"guid": guid, "candidate_roles": sorted(info["roles"]),
                          "protocol_names": info["protocol_names"],
                          "references": refs, "depex_membership": depex,
                          "prior_xrefs": xrefs, "status": "CANDIDATE"})
        if info["protocol_names"]:
            protocol_rows.append({"protocol_names": info["protocol_names"], "guid": guid,
                                  "sha256_guid_bytes_le": digest(info["bytes"]),
                                  "literal_reference_modules": [
                                      {"module": r["module"], "module_name": r["module_name"],
                                       "sha256": r["sha256"], "architecture": r["architecture"],
                                       "phase_hint": r["phase_hint"], "occurrences": r["occurrences"]}
                                      for r in refs],
                                  "depex_membership": depex, "prior_xrefs": xrefs,
                                  "relationship_status": "UNRESOLVED",
                                  "relationship_limit": "GUID equality alone does not prove that a module installs, locates, opens, or consumes this protocol."})

    api_hits = []
    api_patterns = {}
    for name in PROTOCOL_API_NAMES:
        api_patterns[name] = (name.encode("ascii"), name.encode("utf-16le"))
    for module in tables["modules"]:
        path = pe_root / (module["sha256"] + ".efi")
        try:
            binary = path.read_bytes()
        except OSError:
            continue
        module_hits = []
        for name, forms in api_patterns.items():
            offsets = []
            for raw in forms:
                index = 0
                while (index := binary.find(raw, index)) >= 0:
                    section = section_for_offset(module, index)
                    if section:
                        offsets.append({"pe_offset": index,
                                        "rva": section["rva"] + index - section["file_offset"],
                                        "section": section.get("name", ""),
                                        "encoding": "ascii" if raw == forms[0] else "utf16le"})
                    index += 1
            if offsets:
                module_hits.append({"name": name, "occurrences": offsets})
        if module_hits:
            api_hits.append({"module": module["id"], "module_name": module.get("name"),
                             "sha256": module["sha256"], "architecture":
                             "x86_64" if module.get("machine") == 0x8664 else "ia32",
                             "phase_hint": module_phase(module), "string_candidates": module_hits,
                             "status": "CANDIDATE"})

    write(output_dir / "guid-reference-index.json", {
        "status": "CANDIDATE", "source": "central setup database GUID-bearing records",
        "scope": "Raw little-endian GUID byte matches mapped to PE sections; occurrence is not a semantic reference.",
        "modules_scanned": scanned, "modules_failed": failures,
        "distinct_guids": len(pattern_info),
        "literal_occurrences": sum(len(hit["occurrences"]) for rows in occurrences_by_guid.values() for hit in rows),
        "records": guid_rows})
    write(output_dir / "protocol-candidates.json", {
        "status": "CANDIDATE", "modules_scanned_for_guid_literals": scanned,
        "protocol_guid_count": len(protocol_rows),
        "api_literal_modules": len(api_hits),
        "producer_consumer_pairs_asserted": 0,
        "scope": "Protocol names are resolved only when an existing protocol-labeled xref points to exact GUID bytes. New GUID byte matches and DEPEX membership are candidates. No GUID-only producer/consumer link is asserted.",
        "protocols": protocol_rows, "protocol_api_literal_hits": api_hits,
        "modules_failed": failures})
    return {"modules_scanned": scanned, "distinct_guids": len(pattern_info),
            "protocol_guids": len(protocol_rows), "protocol_api_literal_modules": len(api_hits),
            "failures": len(failures)}


def field_span(question):
    if question.get("varstore") and isinstance(question.get("byte_offset"), int) and isinstance(question.get("width_bytes"), int):
        return question["byte_offset"], question["width_bytes"]
    if question.get("varstore") and isinstance(question.get("bit_offset"), int) and isinstance(question.get("width_bits"), int):
        return question["bit_offset"], question["width_bits"], "bits"
    return None


def load_lifecycle(tables):
    lifecycle = json.loads((ROOT / "evidence/setup/lifecycle.json").read_text())
    questions = defaultdict(list)
    for decision in lifecycle.get("decisions", []):
        for question in decision.get("questions", []):
            questions[question].append(decision)
    return lifecycle, questions


def build_conditions(tables, condition_path):
    modules = {x["id"]: x for x in tables["modules"]}
    packages = {x["id"]: x for x in tables["packages"]}
    formsets = {x["id"]: x for x in tables["formsets"]}
    forms = {x["id"]: x for x in tables["forms"]}
    questions = {x["id"]: x for x in tables["questions"]}
    varstores = {x["id"]: x for x in tables["varstores"]}
    questions_by_numeric = defaultdict(list)
    for q in tables["questions"]:
        if q.get("question_id") is not None:
            questions_by_numeric[(q.get("package"), q.get("formset"), q["question_id"])].append(q["id"])
            questions_by_numeric[(None, None, q["question_id"])].append(q["id"])

    reverse_by_question = defaultdict(set)
    reverse_by_field = defaultdict(set)
    signature_uses = defaultdict(list)
    rows = []
    unknown_ops = Counter()
    issue_rows = []
    for condition in tables["conditions"]:
        package = packages.get(condition.get("package"), {})
        module = modules.get(package.get("module"), {})
        expr = condition.get("expression", [])
        operators = [item[1] for item in expr if len(item) > 1]
        op_counts = Counter(operators)
        unknown = sorted(set(operators) - KNOWN_IFR_OPERATORS)
        unknown_ops.update(unknown)
        deps = set()
        unresolved = []
        for numeric, ids in condition.get("question_inputs", {}).items():
            matches = questions_by_numeric.get((condition.get("package"), condition.get("formset"), int(numeric)), [])
            if not matches:
                matches = questions_by_numeric.get((None, None, int(numeric)), [])
            deps.update(matches)
            if not matches:
                unresolved.append({"kind": "question_ref", "question_id": int(numeric)})
            elif len(set(matches)) > 1:
                unresolved.append({"kind": "ambiguous_question_ref", "question_id": int(numeric),
                                   "matches": sorted(set(matches))})
        rule_deps = []
        for rule, ids in condition.get("rule_inputs", {}).items():
            rule_deps.extend(ids if isinstance(ids, list) else [ids])
        explicit_q = condition.get("question")
        if explicit_q:
            deps.add(explicit_q)
        # body_end and package/form coordinates are structural IFR boundaries;
        # retain them as candidate targets without evaluating the expression.
        low, high = condition.get("offset", -1), condition.get("body_end", -1)
        scoped_questions = {q["id"] for q in tables["questions"]
                           if q.get("package") == condition.get("package") and
                           low <= q.get("offset", -2) < high and
                           (condition.get("form") is None or q.get("form") == condition.get("form"))}
        scoped_forms = {f["id"] for f in tables["forms"]
                        if f.get("package") == condition.get("package") and
                        low <= f.get("offset", -2) < high and
                        (condition.get("formset") is None or f.get("formset") == condition.get("formset"))}
        affected_questions = sorted(deps | scoped_questions)
        for qid in affected_questions:
            reverse_by_question[qid].add(condition["id"])
            q = questions.get(qid, {})
            if q.get("varstore"):
                span = field_span(q)
                if span:
                    reverse_by_field[(q["varstore"], *span)].add(condition["id"])
        normalized_expression = [[entry[1], entry[2] if len(entry) > 2 else None,
                                  entry[3] if len(entry) > 3 else None] for entry in expr]
        signature = canonical_id("COND-SIG-", {"kind": condition.get("kind"),
                                                "expression": normalized_expression,
                                                "question_dependencies": sorted(deps),
                                                "rule_dependencies": sorted(rule_deps)}, 24)
        option_uses = []
        for qid in affected_questions:
            q = questions.get(qid, {})
            options = q.get("options", [])
            if isinstance(options, list):
                for index, option in enumerate(options):
                    if not isinstance(option, dict):
                        continue
                    if condition["id"] in option.get("conditions", []):
                        option_uses.append({"question": qid, "option_index": index,
                                            "value": option.get("value"),
                                            "text": option.get("text")})
        formset = formsets.get(condition.get("formset"), {})
        form = forms.get(condition.get("form"), {})
        row = {"id": condition["id"], "signature_id": signature,
               "kind": condition.get("kind"), "package": condition.get("package"),
               "module": package.get("module"), "module_name": module.get("name"),
               "formset": condition.get("formset"), "formset_title": formset.get("title"),
               "form": condition.get("form"), "form_title": form.get("title"),
               "offset": condition.get("offset"), "length": condition.get("length"),
               "body_end": condition.get("body_end"), "expression": expr,
               "operators": sorted(op_counts), "operator_counts": dict(sorted(op_counts.items())),
               "question_dependencies": sorted(deps), "rule_dependencies": sorted(set(rule_deps)),
               "condition_links": condition.get("conditions", []),
               "affected_questions": affected_questions, "affected_forms": sorted(scoped_forms),
               "affected_formsets": [condition["formset"]] if scoped_forms and not condition.get("form") else [],
               "option_uses": option_uses, "unresolved_references": unresolved,
               "uninterpreted_operators": unknown, "status": "CANDIDATE"}
        rows.append(row)
        signature_uses[signature].append(condition["id"])
        if unresolved or unknown:
            issue_rows.append({"condition": condition["id"], "unresolved_references": unresolved,
                               "uninterpreted_operators": unknown})

    repeated = [{"signature_id": key, "occurrence_count": len(value), "condition_ids": sorted(value)}
                for key, value in sorted(signature_uses.items()) if len(value) > 1]
    return {"status": "CANDIDATE", "source": "evidence/setup/conditions.json, questions.json, forms.json, formsets.json, varstores.json",
            "scope": "Indexes explicit IFR expression and structural body ranges. It does not evaluate current visibility, editability, default, or hardware policy.",
            "count": len(rows), "operator_counts": dict(sorted(Counter(op for r in rows for op in r["operators"]).items())),
            "unknown_operator_counts": dict(sorted(unknown_ops.items())),
            "unique_condition_signatures": len(signature_uses), "repeated_signatures": repeated,
            "unresolved_or_uninterpreted_count": len(issue_rows), "conditions": rows,
            "question_to_conditions": {key: sorted(value) for key, value in sorted(reverse_by_question.items())},
            "field_to_conditions": [{"varstore": key[0], "offset": key[1], "width": key[2],
                                     "unit": key[3] if len(key) > 3 else "bytes",
                                     "conditions": sorted(value)}
                                    for key, value in sorted(reverse_by_field.items(), key=lambda x: repr(x[0]))],
            "unresolved": issue_rows,
            "non_ifr_lifecycle_scopes": {"formset_registration": "not determined by IFR condition expressions",
                                          "browser_list_exclusion": "not determined by this index",
                                          "option_suppression": "only listed where an option carries this condition id"}}


def file_offset_for_rva(module, rva):
    for section in module.get("sections", []):
        start = section.get("rva", 0)
        size = section.get("raw_size", 0)
        if size and start <= rva < start + size:
            return section.get("file_offset", 0) + rva - start
    return None


def build_variable_index(tables, discovery, survey_report, work, pcode_workspace, gzip_indexes=False):
    modules = {x["id"]: x for x in tables["modules"]}
    stores = {x["id"]: x for x in tables["varstores"]}
    runtime = {x["id"]: x for x in tables["runtime-variables"]}
    candidate_groups = {}
    by_store = defaultdict(list)
    by_module = defaultdict(list)
    for module_report in discovery.get("modules", []):
        module = modules.get(module_report["module"], {})
        for call in module_report.get("calls", []):
            key = (module_report.get("sha256"), call.get("site_rva"), call.get("operation"),
                   call.get("name"), call.get("guid"), call.get("name_argument"))
            candidate_id = canonical_id("V57-", key)
            row = candidate_groups.setdefault(key, {
                "id": candidate_id, "status": "CANDIDATE",
                "candidate_types": ["Potential variable-service wrapper", "Unresolved call identity"],
                "module": module_report["module"], "module_name": module.get("name"),
                "sha256": module_report.get("sha256"), "architecture":
                "x86_64" if module.get("machine") == 0x8664 else "ia32" if module.get("machine") == 0x14c else "unknown",
                "phase_hint": module_phase(module), "site_rva": call.get("site_rva"),
                "operation": call.get("operation"), "target_rva": call.get("target_rva"),
                "argument_position_for_name": call.get("name_argument"), "name": call.get("name"),
                "guid": call.get("guid"),
                "identity_literal_rvas": {"name": call.get("name_rva"), "guid": call.get("guid_rva")},
                "store_ids": set(), "function_entry_rvas": set(), "argument_shapes": []})
            row["store_ids"].update(call.get("store_ids", []))
            row["function_entry_rvas"].update(call.get("trace_starts", []))
            shape = {"third": call.get("argument_3"), "fourth": call.get("argument_4"),
                     "fifth": call.get("argument_5"),
                     "fourth_pointed_value": call.get("argument_4_pointed_value")}
            if shape not in row["argument_shapes"]:
                row["argument_shapes"].append(shape)

    candidates = []
    for key, record in sorted(candidate_groups.items(), key=lambda x: repr(x[0])):
        store_ids = sorted(record.pop("store_ids"))
        function_starts = sorted(record.pop("function_entry_rvas"))
        record["varstores"] = [{"id": ident, "name": stores.get(ident, runtime.get(ident, {})).get("name"),
                                "guid": stores.get(ident, runtime.get(ident, {})).get("guid"),
                                "size": stores.get(ident, runtime.get(ident, {})).get("size"),
                                "kind": stores.get(ident, runtime.get(ident, {})).get("kind")}
                               for ident in store_ids]
        record["function_entry_rvas"] = function_starts
        record["function_names"] = []
        if pcode_workspace:
            module_sha = record["sha256"]
            function_file = pcode_workspace / (module_sha + ".efi.functions.tsv")
            if function_file.is_file():
                for line in function_file.read_text().splitlines():
                    cols = line.split("\t")
                    if len(cols) >= 2 and int(cols[0], 16) in function_starts:
                        record["function_names"].append({"entry_rva": int(cols[0], 16), "name": cols[1]})
        record["source_argument_origin"] = "same abstract p-code state as exact name and GUID literal anchors"
        record["return_status_checked"] = "unknown in this call identity scan"
        record["reads_writes"] = "unresolved; this pass does not identify the EFI service or prove data-pointer direction"
        record["prior_evidence"] = ["verification/stage56-variable-discovery.json",
                                     "verification/stage57-variable-discovery.json.gz"]
        record["reproduction"] = {"pcode_entry_rvas": function_starts, "exact_call_site_rva": record["site_rva"]}
        candidates.append(record)
        by_module[record["module"]].append(record)
        for ident in store_ids:
            by_store[ident].append(record["id"])

    raw_stop_count = 0
    exact_groups = defaultdict(list)
    for module_report in discovery.get("modules", []):
        for stop in module_report.get("stop_observations", []):
            raw_stop_count += 1
            exact_groups[(module_report["module"], module_report.get("sha256"), stop.get("stop_rva"),
                          stop.get("reason"), stop.get("function_entry_rva"),
                          stop.get("direct_target_rva"))].append(stop)
    site_groups = defaultdict(list)
    function_names_by_module = {}
    pcode_by_module = {}
    for (module_id, module_sha, site, reason, function_entry, target), observations in sorted(exact_groups.items(), key=lambda x: repr(x[0])):
        module = modules.get(module_id, {})
        if reason == "direct_call":
            category = "same_module_direct_call_candidate"
        elif reason in {"indirect_call", "indirect_branch"}:
            category = "indirect_dispatch_unknown"
        elif reason == "unresolved_load_address":
            category = "unresolved_load_address"
        elif reason == "unresolved_store_address":
            category = "unresolved_store_address"
        elif reason == "state_budget":
            category = "resource_budget_stop"
        elif reason.startswith("unsupported_"):
            category = "unsupported_pcode_operation"
        else:
            category = "other_unresolved"
        function_name = None
        if pcode_workspace:
            fn_path = pcode_workspace / (module_sha + ".efi.functions.tsv")
            if module_id not in function_names_by_module:
                names = {}
                if fn_path.is_file():
                    for line in fn_path.read_text().splitlines():
                        cols = line.split("\t")
                        if len(cols) >= 2:
                            names[int(cols[0], 16)] = cols[1]
                function_names_by_module[module_id] = names
            function_name = function_names_by_module[module_id].get(function_entry)
        instruction_size = None
        pcode_names = []
        if pcode_workspace and module_id not in pcode_by_module:
            pc_path = pcode_workspace / (module_sha + ".efi.pcode")
            pcode_by_module[module_id] = load_pcode(pc_path)[-1] if pc_path.is_file() else {}
        code = pcode_by_module.get(module_id, {})
        if site in code:
            instruction_size = code[site][0]
            pcode_names = [op[0] for op in code[site][1]]
        offset = file_offset_for_rva(module, site) if isinstance(site, int) else None
        bytes_sha = None
        if offset is not None:
            binary_path = work / "inventory/local-only/pe" / (module_sha + ".efi")
            if binary_path.is_file() and instruction_size:
                binary = binary_path.read_bytes()
                bytes_sha = digest(binary[offset:offset + instruction_size])
        context = {"id": canonical_id("U57-", [module_sha, site, reason, function_entry, target]),
                   "status": "UNRESOLVED", "module": module_id, "module_name": module.get("name"),
                   "sha256": module_sha, "architecture":
                   "x86_64" if module.get("machine") == 0x8664 else "ia32",
                   "phase_hint": module_phase(module), "site_rva": site, "pe_offset": offset,
                   "instruction_size": instruction_size, "instruction_bytes_sha256": bytes_sha,
                   "pcode_operation_names": pcode_names, "function_entry_rva": function_entry,
                   "function_name": function_name, "issue": reason, "category": category,
                   "direct_target_rva": target, "occurrence_count": len(observations),
                   "states_in_entry": max(row.get("states_in_entry", 0) for row in observations),
                   "dedup_key": {"module_sha256": module_sha, "site_rva": site, "issue": reason,
                                 "function_entry_rva": function_entry, "direct_target_rva": target},
                   "next_step": "Resume at this original instruction RVA in the named Ghidra function; validate bytes with GNU and LLVM, then resolve the target/dataflow without treating this stop as semantic evidence.",
                   "evidence": ["verification/stage57-variable-discovery.json.gz"]}
        site_groups[(module_id, module_sha, site, reason, target)].append(context)

    site_records = []
    for (module_id, module_sha, site, reason, target), contexts in sorted(site_groups.items(), key=lambda x: repr(x[0])):
        first = contexts[0]
        site_records.append({"id": canonical_id("US57-", [module_sha, site, reason, target]),
                             "status": "UNRESOLVED", "module": module_id,
                             "module_name": first.get("module_name"), "sha256": module_sha,
                             "architecture": first.get("architecture"), "phase_hint": first.get("phase_hint"),
                             "site_rva": site, "pe_offset": first.get("pe_offset"),
                             "instruction_size": first.get("instruction_size"),
                             "instruction_bytes_sha256": first.get("instruction_bytes_sha256"),
                             "pcode_operation_names": first.get("pcode_operation_names", []),
                             "issue": reason, "category": first.get("category"),
                             "direct_target_rva": target, "context_count": len(contexts),
                             "occurrence_count": sum(c["occurrence_count"] for c in contexts),
                             "contexts": [{"context_id": c["id"], "function_entry_rva": c["function_entry_rva"],
                                           "function_name": c["function_name"], "states_in_entry": c["states_in_entry"]}
                                          for c in contexts],
                             "evidence": ["verification/stage57-variable-discovery.json.gz"]})

    literal_by_store = defaultdict(list)
    for ident, row in survey_report.get("records", {}).items():
        for hit in row.get("modules", []):
            if hit.get("name_offsets") or hit.get("guid_offsets"):
                literal_by_store[ident].append({"module": hit["module"],
                                                "name_offsets": hit.get("name_offsets", []),
                                                "guid_offsets": hit.get("guid_offsets", [])})
    return {"status": "CANDIDATE", "source_report": "verification/stage57-variable-discovery.json.gz",
            "scope": discovery.get("scope"), "candidate_count": len(candidates),
            "by_name": dict(sorted(Counter(c["name"] for c in candidates).items())),
            "candidates": candidates,
            "store_literal_peers": {ident: peers for ident, peers in sorted(literal_by_store.items())},
            "unresolved_dedup": {"status": "UNRESOLVED", "raw_observations": raw_stop_count,
                                 "deduplicated_function_contexts": sum(len(rows) for rows in site_groups.values()),
                                 "duplicate_observations_removed": raw_stop_count - sum(len(rows) for rows in site_groups.values()),
                                 "site_level_records": len(site_records),
                                 "function_contexts_aggregated": sum(len(rows) for rows in site_groups.values()) - len(site_records),
                                 "report": "unresolved-site-review.json" + (".gz" if gzip_indexes else ""),
                                 "limits": "Exact dedupe key is module SHA-256, stop RVA, issue, containing function entry, and direct target. Site-level records aggregate separate function contexts and keep every context."},
            "unresolved_site_records": site_records,
            "candidate_ids_by_store": {key: sorted(value) for key, value in sorted(by_store.items())},
            "per_module_candidate_count": {key: len(value) for key, value in sorted(by_module.items())}}


def build_fields_and_queue(tables, lifecycle, lifecycle_questions, conditions, variable_index,
                           survey_report, output_dir, queue_root, gzip_indexes=False):
    modules = {x["id"]: x for x in tables["modules"]}
    packages = {x["id"]: x for x in tables["packages"]}
    formsets = {x["id"]: x for x in tables["formsets"]}
    forms = {x["id"]: x for x in tables["forms"]}
    stores = {x["id"]: x for x in tables["varstores"]}
    q_to_conditions = conditions["question_to_conditions"]
    condition_by_id = {x["id"]: x for x in conditions["conditions"]}
    vars_by_store = defaultdict(list)
    for record in variable_index["candidates"]:
        for item in record["varstores"]:
            if item["id"]:
                vars_by_store[item["id"]].append(record["id"])
    literal_by_store = variable_index["store_literal_peers"]

    fields = {}
    questions_by_id = {x["id"]: x for x in tables["questions"]}
    for q in tables["questions"]:
        span = field_span(q)
        if not q.get("varstore"):
            key = ("unlocated", q["id"])
        elif span:
            key = (q["varstore"], *span)
        else:
            key = (q["varstore"], "unknown-coordinate")
        if key not in fields:
            fields[key] = {"id": canonical_id("F57-", key), "varstore": q.get("varstore"),
                           "coordinate": {"offset": span[0], "width": span[1],
                                          "unit": span[2] if len(span) > 2 else "bytes"} if span else None,
                           "question_ids": [], "status": "CANDIDATE"}
        fields[key]["question_ids"].append(q["id"])
    coordinate_to_lifecycle = defaultdict(list)
    for q in tables["questions"]:
        if q["id"] in lifecycle_questions:
            span = field_span(q)
            if span and q.get("varstore"):
                coordinate_to_lifecycle[(q["varstore"], *span)].extend(lifecycle_questions[q["id"]])

    field_records = []
    for key, field in sorted(fields.items(), key=lambda x: repr(x[0])):
        qrows = [questions_by_id[qid] for qid in field["question_ids"]]
        store_id = field.get("varstore")
        store = stores.get(store_id, {})
        package_ids = sorted({q.get("package") for q in qrows if q.get("package")})
        formset_ids = sorted({q.get("formset") for q in qrows if q.get("formset")})
        options = [{"question": q["id"], "options": q.get("options", [])}
                   for q in qrows if q.get("options")]
        defaults = [{"question": q["id"], "defaults": q.get("defaults", []),
                     "checkbox_defaults": q.get("checkbox_defaults")}
                    for q in qrows if q.get("defaults") or q.get("checkbox_defaults")]
        overlaps = []
        coordinate = field.get("coordinate")
        if coordinate and coordinate["unit"] == "bytes":
            start, end = coordinate["offset"], coordinate["offset"] + coordinate["width"]
            for other_key, other in fields.items():
                if other["id"] == field["id"] or other.get("varstore") != store_id:
                    continue
                other_coord = other.get("coordinate")
                if other_coord and other_coord["unit"] == "bytes":
                    other_start = other_coord["offset"]
                    other_end = other_start + other_coord["width"]
                    if start < other_end and other_start < end:
                        overlaps.append({"field_id": other["id"], "offset": other_start,
                                         "width": other_coord["width"]})
        span_key = (store_id, *coordinate.values()) if coordinate else None
        prior_lifecycle = []
        if coordinate:
            prior_lifecycle = [x.get("id") for q in qrows
                                for x in lifecycle_questions.get(q["id"], [])]
            # Same-coordinate neighbors can supply scoped code evidence for the
            # byte, but the evidence does not automatically cover every question.
            prior_lifecycle += [x.get("id") for x in coordinate_to_lifecycle.get((store_id, *field_span(qrows[0])), [])] if qrows else []
        field_records.append({"id": field["id"], "status": "CANDIDATE",
                              "declared_storage": {"varstore": store_id, "name": store.get("name"),
                                                   "guid": store.get("guid"), "size": store.get("size"),
                                                   "kind": store.get("kind")},
                              "coordinate": coordinate, "question_ids": sorted(field["question_ids"]),
                              "field_names": sorted({q.get("variable_name") for q in qrows if q.get("variable_name")}),
                              "declared_types": sorted({q.get("type", q.get("kind", "unknown")) for q in qrows}),
                              "options": options, "defaults": defaults,
                              "conditions": sorted({cid for q in qrows for cid in q_to_conditions.get(q["id"], [])}),
                              "formset_ids": formset_ids, "package_ids": package_ids,
                              "overlapping_fields": overlaps,
                              "related_lifecycle_decisions": sorted(set(prior_lifecycle)),
                              "potential_native_variable_accesses": sorted(set(vars_by_store.get(store_id, []))),
                              "literal_identity_peer_count": len(literal_by_store.get(store_id, [])),
                              "literal_identity_peer_index": "variable-access-review.json" + (".gz" if gzip_indexes else "") + "#store_literal_peers",
                              "runtime_storage_validation": "declared IFR offset/width only; no runtime allocation size or persisted bytes are established"})

    covered = set(lifecycle_questions)
    unanswered = [q for q in tables["questions"] if q["id"] not in covered]
    queue_groups = defaultdict(list)
    for q in unanswered:
        package = packages.get(q.get("package"), {})
        module = modules.get(package.get("module"), {})
        fs = formsets.get(q.get("formset"), {})
        store = stores.get(q.get("varstore"), {})
        consumers = tuple(sorted(set(vars_by_store.get(q.get("varstore"), []))))
        key = (q.get("varstore") or "UNBOUND", package.get("module") or "UNKNOWN_MODULE",
               q.get("formset") or "UNKNOWN_FORMSET", consumers)
        queue_groups[key].append(q)

    queue_root.mkdir(parents=True, exist_ok=True)
    for old in queue_root.glob("packet-*.json"):
        old.unlink()
    packets = []
    for (store_id, module_id, fsid, consumers), qrows in sorted(queue_groups.items(), key=lambda x: repr(x[0])):
        store = stores.get(store_id, {})
        module = modules.get(module_id, {})
        fs = formsets.get(fsid, {})
        phase = module_phase(module)
        packet_id = canonical_id("S57-", [store_id, module_id, fsid, consumers], 20)
        qdata = []
        used_condition_ids = set()
        field_ids = set()
        for q in qrows:
            span = field_span(q)
            fkey = (q.get("varstore"), *span) if span else ((q.get("varstore"), "unknown-coordinate") if q.get("varstore") else ("unlocated", q["id"]))
            field = fields.get(fkey)
            qconditions = sorted(set(q.get("conditions", [])) | set(q_to_conditions.get(q["id"], [])))
            used_condition_ids.update(qconditions)
            if field:
                field_ids.add(field["id"])
            qdata.append({"id": q["id"], "question_id": q.get("question_id"),
                          "prompt": q.get("prompt"), "kind": q.get("kind"),
                          "type": q.get("type"), "varstore": q.get("varstore"),
                          "coordinate": {"offset": span[0], "width": span[1],
                                         "unit": span[2] if len(span) > 2 else "bytes"} if span else None,
                          "field_id": field.get("id") if field else None,
                          "variable_name": q.get("variable_name"), "flags": q.get("flags"),
                          "range": q.get("range"), "allowed": q.get("allowed"),
                          "options": q.get("options", []), "defaults": q.get("defaults", []),
                          "conditions": qconditions,
                          "form": q.get("form"), "form_title": forms.get(q.get("form"), {}).get("title"),
                          "help_sources": q.get("help_sources", [])})
        cond_rows = [condition_by_id[cid] for cid in sorted(used_condition_ids) if cid in condition_by_id]
        literal_peers = literal_by_store.get(store_id, [])
        candidates = [c for c in variable_index["candidates"]
                      if any(v.get("id") == store_id for v in c.get("varstores", []))]
        suffix = ".json.gz" if gzip_indexes else ".json"
        source_packet = {"packet_id": packet_id, "status": "NEEDS_REVIEW",
                         "grouping": {"varstore": store_id, "varstore_name": store.get("name"),
                                      "guid": store.get("guid"), "formset": fsid,
                                      "formset_title": fs.get("title"), "source_module": module_id,
                                      "source_module_name": module.get("name"),
                                      "phase_hint": phase, "potential_consumer_candidate_ids": list(consumers)},
                         "counts": {"questions": len(qdata), "fields": len(field_ids),
                                    "conditions": len(cond_rows)},
                         "source_firmware": {"module_sha256": module.get("sha256"),
                                             "formset": fsid, "package_ids": sorted({q.get("package") for q in qrows})},
                         "questions": qdata,
                         "fields": [{"field_id": fid, "index": "evidence/setup/stage57/field-review-index" + suffix + "#fields"}
                                    for fid in sorted(field_ids)],
                         "conditions": [{"condition_id": row["id"], "signature_id": row["signature_id"],
                                         "kind": row["kind"], "operators": row["operators"],
                                         "question_dependencies": row["question_dependencies"],
                                         "unresolved_references": row["unresolved_references"],
                                         "index": "evidence/setup/stage57/ifr-condition-index" + suffix + "#conditions"}
                                        for row in cond_rows],
                         "variable_call_candidate_ids": [c["id"] for c in candidates],
                         "variable_call_index": "evidence/setup/stage57/variable-access-review" + suffix + "#candidates",
                         "literal_identity_peers": {"count": len(literal_peers),
                                                     "index": "evidence/setup/stage57/variable-access-review" + suffix + "#store_literal_peers"},
                         "related_paths": [p["id"] for p in tables.get("paths-stage56", [])
                                           if store_id in p.get("records", []) or
                                           any(q["id"] in p.get("records", []) for q in qrows)],
                         "prior_lifecycle_decisions": [d["id"] for q in qrows
                                                       for d in lifecycle_questions.get(q["id"], [])],
                         "next_review_start": {"question_ids": [q["id"] for q in qrows],
                                               "field_ids": sorted(field_ids),
                                               "candidate_call_ids": [c["id"] for c in candidates],
                                               "unresolved_questions": ["Which native consumer reads each field?",
                                                                        "Which values are accepted or ignored?",
                                                                        "Which conditions affect actual entry visibility?"],
                                               "do_not_infer": ["actual setup UI visibility from defaults",
                                                                "runtime storage size from declared field width",
                                                                "hardware application from an IFR declaration"]},
                         "reusable_checks": ["verification/stage55-setup.json",
                                             "verification/stage56-checkpoint13-setup.json",
                                             "verification/stage56-checkpoint13-suite.json"],
                         "evidence_links": ["evidence/setup/modules.json", "evidence/setup/packages.json",
                                            "evidence/setup/formsets.json", "evidence/setup/questions.json",
                                            "evidence/setup/varstores.json", "evidence/setup/conditions.json",
                                            "evidence/setup/lifecycle.json", "verification/stage56-variable-discovery.json",
                                            "verification/stage57-variable-discovery.json.gz"]}
        dest = queue_root / f"packet-{packet_id}.json"
        write(dest, source_packet)
        if gzip_indexes:
            packet_relative = dest.with_suffix(dest.suffix + ".gz")
        else:
            packet_relative = dest
        try:
            packet_path = packet_relative.relative_to(ROOT).as_posix()
        except ValueError:
            packet_path = str(packet_relative)
        packets.append({"packet_id": packet_id, "path": packet_path,
                        "status": "NEEDS_REVIEW", "varstore": store_id,
                        "formset": fsid, "source_module": module_id,
                        "candidate_consumer_ids": list(consumers),
                        "question_count": len(qdata), "field_count": len(field_ids),
                        "condition_count": len(cond_rows)})

    byte_coordinates_by_declaration = set()
    byte_coordinates_by_storage_signature = set()
    for record in field_records:
        coordinate = record.get("coordinate")
        storage = record.get("declared_storage", {})
        if coordinate and coordinate.get("unit") == "bytes" and storage.get("varstore"):
            byte_coordinates_by_declaration.add((storage["varstore"], coordinate["offset"], coordinate["width"]))
            byte_coordinates_by_storage_signature.add((storage.get("kind"), storage.get("guid"),
                                                       storage.get("name"), storage.get("size"),
                                                       coordinate["offset"], coordinate["width"]))
    write(output_dir / "field-review-index.json", {
        "status": "CANDIDATE", "varstores": len(stores),
        "declared_coordinate_count": sum(1 for f in field_records if f.get("coordinate")),
        "unique_byte_coordinate_count_by_varstore_declaration_id": len(byte_coordinates_by_declaration),
        "unique_byte_coordinate_count_by_full_storage_signature": len(byte_coordinates_by_storage_signature),
        "field_count_including_unlocated_questions": len(field_records),
        "questions": len(tables["questions"]), "fields": field_records,
        "scope": "Groups by VarStore identity plus exact byte/bit coordinates; identical names/GUIDs across VarStores remain distinct. IFR declarations do not establish runtime allocation or effective state."})
    write(queue_root / "index.json", {
        "status": "NEEDS_REVIEW", "scope": "Grouped engineering review packets for questions without lifecycle evidence in the committed lifecycle decisions.",
        "unanswered_questions": len(unanswered), "packets": packets,
        "packet_count": len(packets), "queue_path": "evidence/setup/review-queue/",
        "query_keys": ["varstore", "formset", "source_module", "candidate_consumer_ids", "packet_id"],
        "important_limit": "Packet preparation is not semantic resolution and does not imply the setting is accepted, consumed, persisted, or applied to hardware."})
    return {"fields": len(field_records), "unanswered_questions": len(unanswered),
            "review_packets": len(packets), "questions_with_coordinates":
            sum(1 for q in tables["questions"] if field_span(q)),
            "distinct_byte_coordinates_by_varstore_declaration_id": len(byte_coordinates_by_declaration),
            "distinct_byte_coordinates_by_full_storage_signature": len(byte_coordinates_by_storage_signature)}


def build_hidden_interface_index(tables, protocol_report, survey_report, lifecycle):
    terms = {"Front Page": ("front page", "frontpage"),
             "Device Manager": ("device manager", "devicemanager"),
             "Advance": ("advance", "advanced"),
             "AMD Overclocking": ("amd overclocking", "overclocking"),
             "AMD PMF": ("amd pmf", "pmf", "pmfsetupvar"),
             "RAIDXpert2": ("raidxpert2", "raid xpert", "raid"),
             "Cloud Recovery": ("cloud recovery", "cloudrecovery"),
             "Engineering/service": ("engineering", "manufacturing", "maintenance", "service")}
    interfaces = tables.get("interfaces", [])
    formsets = tables.get("formsets", [])
    packages = tables.get("packages", [])
    modules = {x["id"]: x for x in tables["modules"]}
    hits = []
    for fs in formsets:
        title = (fs.get("title") or "").lower()
        matched = [label for label, patterns in terms.items() if any(p in title for p in patterns)]
        if matched:
            package = next((p for p in packages if p["id"] == fs.get("package")), {})
            module = modules.get(package.get("module"), {})
            hits.append({"kind": "FormSet title", "formset": fs["id"], "title": fs.get("title"),
                         "guid": fs.get("guid"), "package": fs.get("package"),
                         "module": package.get("module"), "module_name": module.get("name"),
                         "sha256": module.get("sha256"), "matched_topics": matched,
                         "status": "CANDIDATE"})
    for interface in interfaces:
        fs = next((f for f in formsets if f["id"] == interface.get("formset")), {})
        package = next((p for p in packages if p["id"] == interface.get("package")), {})
        module = modules.get(interface.get("module"), {})
        title = (fs.get("title") or "").lower()
        matched = [label for label, patterns in terms.items() if any(p in title for p in patterns)]
        hits.append({"kind": "Existing interface inventory", "interface_id": interface["id"],
                     "classification": interface.get("classification"),
                     "formset": interface.get("formset"), "title": fs.get("title"),
                     "guid": fs.get("guid"), "package": interface.get("package"),
                     "module": interface.get("module"), "module_name": module.get("name"),
                     "sha256": module.get("sha256"), "matched_topics": matched,
                     "registration_paths": interface.get("registration_paths", []),
                     "relevant_paths": interface.get("relevant_paths", []),
                     "runtime_visibility": interface.get("runtime_visibility"),
                     "supported_entry": interface.get("supported_entry"),
                     "status": "NEEDS_REVIEW" if interface.get("runtime_visibility") == "UNKNOWN" else "CANDIDATE"})

    xrefs_by_protocol = defaultdict(list)
    for record in protocol_report.get("protocols", []):
        for name in record["protocol_names"]:
            xrefs_by_protocol[name].append(record)
    protocol_topics = ["HiiDatabase", "HiiString", "HiiConfigRouting", "HiiConfigAccess",
                       "FormBrowser2", "LoadFile", "LoadFile2", "ReadyToBoot", "EndOfDxe"]
    protocol_links = []
    for name in protocol_topics:
        for record in xrefs_by_protocol.get(name, []):
            protocol_links.append({"topic": name, "guid": record["guid"],
                                   "references": record.get("literal_reference_modules", []),
                                   "prior_xrefs": record.get("prior_xrefs", []),
                                   "status": "CANDIDATE"})

    variable_names = {"CrbItem", "MfgMode", "LBLDESP", "PrePostHotkey", "Novo", "AMD_PBS_SETUP",
                      "AmdSetup", "AmdSetupStx", "AodSetupStx", "PmfSetupVar", "HTTP_BOOT_URI_LIST"}
    variable_hits = []
    for ident, rec in survey_report.get("records", {}).items():
        if rec.get("name") in variable_names:
            for hit in rec.get("modules", []):
                variable_hits.append({"variable_id": ident, "name": rec.get("name"),
                                      "guid": rec.get("guid"), "module": hit["module"],
                                      "name_offsets": hit.get("name_offsets", []),
                                      "guid_offsets": hit.get("guid_offsets", []),
                                      "status": "CANDIDATE"})
    return {"status": "CANDIDATE", "scope": "Connects the existing 57-record interface inventory, IFR titles, protocol and variable literal indexes, and reviewed Stage 55/56 paths. No reference alone is treated as opening or exposing a UI.",
            "topic_keywords": {key: list(value) for key, value in terms.items()},
            "interface_and_formset_candidates": hits, "protocol_candidates": protocol_links,
            "named_variable_candidates": variable_hits,
            "existing_interface_count": len(interfaces),
            "open_visibility_or_entry_records": sum(1 for x in interfaces if x.get("runtime_visibility") == "UNKNOWN" or x.get("supported_entry") == "UNKNOWN"),
            "known_lifecycle_open_records": [x.get("id") for x in lifecycle.get("open", [])],
            "explicitly_unresolved": ["root Front Page enrollment", "actual Device Manager route result",
                                      "AMD Overclocking/PMF/RAIDXpert2 entry gating", "Cloud Recovery entry and authorization",
                                      "engineering and manufacturing service menu route"],
            "limits": ["GUID and name matches are structural candidates.",
                       "SendForm/LoadImage/StartImage/API literal presence does not prove a route is reached.",
                       "No authorization or security bypass behavior is analyzed."]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path, help="prepare_handoff output containing inventory/local-only/pe")
    parser.add_argument("--output", type=Path, default=ROOT / "evidence/setup/stage57")
    parser.add_argument("--review-queue", type=Path, default=ROOT / "evidence/setup/review-queue")
    parser.add_argument("--discovery", type=Path, default=ROOT / "verification/stage57-variable-discovery.json.gz")
    parser.add_argument("--pcode-workspace", type=Path)
    parser.add_argument("--gzip-indexes", action="store_true",
                        help="gzip detailed JSON indexes and review packets; keep entry-point indexes readable")
    args = parser.parse_args()
    tables, _, _, _ = load_database()
    work = args.work.resolve()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    survey_report = survey(work, tables)
    write(output / "variable-store-literal-survey.json", survey_report)
    protocol_metrics = build_guid_index(work, tables, output)
    if args.discovery.suffix == ".gz":
        with gzip.open(args.discovery, "rt", encoding="utf-8") as stream:
            discovery = json.load(stream)
    else:
        discovery = json.loads(args.discovery.read_text())
    variable_index = build_variable_index(tables, discovery, survey_report, work, args.pcode_workspace,
                                         gzip_indexes=args.gzip_indexes)
    unresolved_site_records = variable_index.pop("unresolved_site_records")
    unresolved_summary = dict(variable_index["unresolved_dedup"])
    unresolved_summary["category_counts"] = dict(sorted(Counter(row.get("category") for row in unresolved_site_records).items()))
    unresolved_summary["issue_counts"] = dict(sorted(Counter(row.get("issue") for row in unresolved_site_records).items()))
    write(output / "variable-access-review.json", variable_index)
    write(output / "unresolved-site-review.json", {
        **unresolved_summary, "records": unresolved_site_records})
    conditions = build_conditions(tables, output / "ifr-condition-index.json")
    write(output / "ifr-condition-index.json", conditions)
    lifecycle, lifecycle_questions = load_lifecycle(tables)
    queue_root = args.review_queue.resolve()
    field_metrics = build_fields_and_queue(tables, lifecycle, lifecycle_questions,
                                          conditions, variable_index, survey_report, output, queue_root,
                                          gzip_indexes=args.gzip_indexes)
    protocol = json.loads((output / "protocol-candidates.json").read_text())
    hidden = build_hidden_interface_index(tables, protocol, survey_report, lifecycle)
    write(output / "hidden-interface-candidates.json", hidden)
    report = {"status": "CANDIDATE", "stage": 57,
              "source_commit": "8702b40a99cbeecea16e8f06d0449d0cc46fd712",
              "semantics": "Candidate-preparation coverage is separate from the semantic baseline and does not mean firmware understanding is complete.",
              "database_counts": {"modules": len(tables["modules"]), "protocol_xrefs":
                                  sum(1 for row in tables["xrefs"] if any(x.startswith("protocol:") for x in row.get("labels", []))),
                                  "questions": len(tables["questions"]), "conditions": len(tables["conditions"]),
                                  "varstores": len(tables["varstores"]), "formsets": len(tables["formsets"]),
                                  "lifecycle_questions": len(lifecycle_questions)},
              "protocol_guid_scan": protocol_metrics,
              "variable_candidates": len(variable_index["candidates"]),
              "raw_stop_observations": variable_index["unresolved_dedup"]["raw_observations"],
              "deduplicated_function_contexts": variable_index["unresolved_dedup"]["deduplicated_function_contexts"],
              "deduplicated_unresolved_sites": variable_index["unresolved_dedup"]["site_level_records"],
              "removed_duplicate_observations": variable_index["unresolved_dedup"]["duplicate_observations_removed"],
              "ifr_condition_records": len(conditions["conditions"]),
              "ifr_question_reverse_links": len(conditions["question_to_conditions"]),
              "field_queue": field_metrics,
              "unresolved_categories": unresolved_summary["category_counts"],
              "files": ["protocol-candidates.json", "guid-reference-index.json",
                        "variable-store-literal-survey.json", "variable-access-review.json",
                        "unresolved-site-review.json", "ifr-condition-index.json", "field-review-index.json",
                        "hidden-interface-candidates.json",
                        "../review-queue/index.json"],
              "limits": ["Candidate preparation is not semantic resolution.",
                         "No dynamic interface visibility or hardware application was inferred.",
                         "Raw p-code observation RVAs are populated only when a fresh export/replay report is supplied."]}
    write(output / "coverage.json", report)
    if args.gzip_indexes:
        for path in output.glob("*.json"):
            if path.name == "coverage.json":
                continue
            compressed = path.with_suffix(path.suffix + ".gz")
            with path.open("rb") as source, compressed.open("wb") as target:
                with gzip.GzipFile(filename="", mode="wb", fileobj=target, compresslevel=9, mtime=0) as stream:
                    stream.write(source.read())
            path.unlink()
        for path in queue_root.glob("packet-*.json"):
            compressed = path.with_suffix(path.suffix + ".gz")
            with path.open("rb") as source, compressed.open("wb") as target:
                with gzip.GzipFile(filename="", mode="wb", fileobj=target, compresslevel=9, mtime=0) as stream:
                    stream.write(source.read())
            path.unlink()
        report["files"] = [item + ".gz" if item.endswith(".json") and not item.endswith("review-queue/index.json") else item
                            for item in report["files"]]
        write(output / "coverage.json", report)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
