#!/usr/bin/env python3
"""Join the PSCN24WW setup evidence, replay native windows and query a lifecycle."""
import argparse
import json
from pathlib import Path
import re
import subprocess
from uuid import UUID

from extract_amd_pei import sections
from hii_string_inventory import scan as scan_hii_strings
from pcd_inventory import amd_stream, parse as parse_pcd
from setup_field_candidates import build_report
from setup_ifr_map import read, sha, string_value, write
from setup_lifecycle import breakdown, metrics, query, reverse_lookup
from setup_pcode_flow import analyze as trace_pcode, load_pcode
from setup_store_inventory import survey
from setup_code_xrefs import LengthChecker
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
    "audio": ("PE:decoded-main:dbb7b0", 46),
    "wwan": ("PE:decoded-main:db0470", 7),
    "camera": ("PE:decoded-main:e6d708", 57),
    "edp": ("PE:decoded-main:dbc334", 20),
    "lid": ("PE:decoded-main:e72fe8", 12),
    "d3cold": ("PE:decoded-main:dab324", 93),
    "pbs_agesa": ("PE:amd-pei:674c0", 39),
    "pbs_typec": ("PE:amd-pei:df800", 768),
    "pmf_pei": ("PE:amd-pei:56440", 768),
    "aod_shape": ("PE:amd-pei:6a140", 216),
    "acpi_override_scope": ("PE:decoded-main:1870cd8", 7),
    "acpi_provider_scope": ("PE:decoded-main:1ae20c", 20),
    "acpi_oem_header": ("PE:decoded-main:1160bf4", 4),
    "acpi_override_header": ("PE:decoded-main:11c2624", 4),
    "camera_install": ("PE:decoded-main:e6d708", 1030),
    "ip4_route": ("PE:decoded-main:b588c0", 266),
    "ip6_route": ("PE:decoded-main:b880a8", 8),
    "ip6_callback": ("PE:decoded-main:b880a8", 43),
    "ip6_restore": ("PE:decoded-main:b880a8", 12),
    "http_route": ("PE:decoded-main:be6c98", 1536),
    "d3_provider": ("PE:decoded-main:d1da8c", 29),
    "d3_once": ("PE:decoded-main:dab324", 3),
    "pmf_dxe_projection": ("PE:decoded-main:db20d8", 7),
    "pxe_uri_gate": ("PE:decoded-main:b4158c", 9),
    "dialog_callback": ("PE:decoded-main:b27264", 28),
    "uma_sync": ("PE:decoded-main:d9c1ac", 28),
    "cloud_bds": ("PE:decoded-main:13ac30", 18),
    "cloud_selected_option": ("PE:decoded-main:13ac30", 20),
    "cloud_manager": ("PE:decoded-main:3cc210", 12),
    "cloud_maint": ("PE:decoded-main:3edda0", 12),
    "cloud_confirm": ("PE:decoded-main:87d168", 10),
    "aod_dxe_routes": ("PE:decoded-main:dca124", 16),
    "aod_smm_storage": ("PE:decoded-main:df9d2c", 36),
    "front_bds_checkpoint": ("PE:decoded-main:13ac30", 3),
    "front_enrollment": ("PE:decoded-main:f14c28", 9),
    "system_config_mirror": ("PE:decoded-main:87d168", 13),
    "cbs_usb4_projection": ("PE:amd-pei:117420", 33),
    "usb4_pei_gate": ("PE:amd-pei:116460", 4),
    "usb4_dxe_gate": ("PE:decoded-main:1aa3530", 4),
}

FCH_NAMESPACE = "d4d8435f-fffb-4acb-a04d-ff0fad677fe9"
AMD_NAMESPACE = "7788adf0-9788-4a3f-83fa-cb512e7cf8dd"
FCH_PCD = {
    0xfc040: ("BOOL", 1), 0xfc050: ("BOOL", 0),
    0xfc041: ("UINT8", 255), 0xfc051: ("UINT8", 255),
}
USB4_PCD = {
    0xb40000: ("BOOL", 1), 0xfc040: ("BOOL", 1), 0xfc043: ("BOOL", 1),
    0xfc050: ("BOOL", 0), 0xfc053: ("BOOL", 1),
}


def pcd_databases(main, fd, inventory):
    slices = (("decoded-main", main, 0x8ccdc, 65936),
              ("amd-pei", amd_stream(fd), 0x6c84, 14944))
    databases = {}
    for stream, binary, start, length in slices:
        require(sha(binary) == inventory["streams"][stream]["sha256"], "wrong PCD source stream")
        raw = binary[start:start + length]
        databases[stream] = start, raw, parse_pcd(raw)
    return databases


def scoped_pcd_defaults(databases, namespace, expected):
    results = {}
    for stream, (start, raw, database) in databases.items():
        rows = {}
        for mapping in database["mappings"]:
            token = mapping["external_token"]
            if token not in expected or database["guid_table"][mapping["guid_index"]] != namespace:
                continue
            desc = database["descriptors"][mapping["local_token"] - 1]
            typ, value = expected[token]
            offset = desc["offset"]
            found = int.from_bytes(raw[offset:offset + desc["reference_width"]], "little")
            require(desc["state"] == "initialized" and (desc["datum_type"], found) == (typ, value),
                    f"PCD type/default disagreement for {stream} {token:#x}")
            rows[f"{token:#x}"] = {"type": typ, "static_value": value,
                                    "local_token": mapping["local_token"],
                                    "map_stream_offset": start + mapping["map_offset"],
                                    "value_stream_offset": start + offset}
        require(len(rows) == len(expected), f"missing scoped PCD defaults in {stream}")
        results[stream] = {"database_sha256": database["sha256"], "tokens": rows}
    return {"scope": "Static database defaults and storage types", "namespace": namespace, "streams": results}


def camera_tables(main, records, work):
    ffs = records["FFS:decoded-main:e6d6b0"]
    start, end = ffs["offset"], ffs["offset"] + ffs["length"]
    require(sha(main[start:end]) == ffs["sha256"], "wrong AmdIspCamera FFS")
    require(main[start:start + 16] == UUID(ffs["guid"]).bytes_le
            and int.from_bytes(main[start + 20:start + 23], "little") == ffs["length"],
            "camera FFS layout disagrees")
    assets = []
    for row in sections(main, start + 24, end):
        if row["type"] != 0x19:
            continue
        offset = row["offset"] + 4
        raw = main[offset:row["offset"] + row["length"]]
        require(len(raw) >= 36 and raw[:4] == b"SSDT" and sum(raw) % 256 == 0
                and int.from_bytes(raw[4:8], "little") == len(raw), "camera SSDT header mismatch")
        assets.append({"raw_section_instance": len(assets), "oem_table_id": raw[16:24].rstrip(b"\0").decode("ascii"),
                       "stream_offset": offset, "length": len(raw), "sha256": sha(raw)})
    require({row["oem_table_id"] for row in assets} == {f"CAM{i}" for i in range(1, 12)}
            and len(assets) == 11, "camera alternatives differ")
    expected = {(r["offset"], r["length"], r["oem_table_id"], r["sha256"])
                for r in read(work / "inventory/acpi.json") if r.get("ffs_guid") == ffs["guid"]}
    require({(r["stream_offset"], r["length"], r["oem_table_id"], r["sha256"]) for r in assets} == expected,
            "camera layout differs from independent ACPI inventory")
    return {"scope": "Original SSDTs in RAW-section order of the pinned AmdIspCamera FFS",
            "ffs": ffs["id"], "guid": ffs["guid"], "ffs_sha256": ffs["sha256"], "assets": assets}


def upep_table(main, records):
    ffs = records["FFS:decoded-main:da84c0"]
    start, end = ffs["offset"], ffs["offset"] + ffs["length"]
    require(sha(main[start:end]) == ffs["sha256"], "wrong UPEP FFS")
    rows = sections(main, start + 24, end)
    require(len(rows) == 1 and rows[0]["type"] == 0x19, "UPEP RAW section framing")
    offset = rows[0]["offset"] + 4
    raw = main[offset:offset + rows[0]["length"] - 4]
    require(raw[:4] == b"SSDT" and raw[16:24] == b"UPEP\0\0\0\0" and sum(raw) % 256 == 0
            and int.from_bytes(raw[4:8], "little") == len(raw), "UPEP ACPI identity")
    tags = {}
    for tag in (b"SLX4", b"NVD3", b"LOD3", b"SDD3"):
        hits = [i for i in range(8, len(raw) - 5) if raw[i:i + 4] == tag]
        matches = [i for i in hits if raw[i - 1] == 0x08]
        require(len(matches) == 1 and raw[matches[0] + 4:matches[0] + 6] == b"\x0a\x55",
                f"UPEP {tag!r} original NameOp/BytePrefix literal disagrees")
        tags[tag.decode()] = {"literal_tag_offsets": hits, "name_tag_offset": matches[0],
                              "original_byte": raw[matches[0] + 5]}
    return {"scope": "SSDT-relative offsets of original AML NameOp/BytePrefix pairs",
            "ffs": ffs["id"], "ffs_sha256": ffs["sha256"], "stream_offset": offset,
            "length": len(raw), "sha256": sha(raw), "tags": tags}

PBS = "VS:decoded-main:d98929"
FLOW_SCOPES = {
    "delay": {
        "windows": ["972:9a6"], "entries": {"0x976": None},
        "readers": {"0x286c": {"argument": 0, "size": 230, "store": "V55-SETUP"}},
        "expected": {"0x976": (0x985, "V55-SETUP", 0xe2, 1)},
    },
    "pbs_agesa": {
        "windows": ["93d:9cb"], "entries": {"0x93d": None},
        "reader_sites": {"0x957": {"argument": 5, "size": 384, "store": PBS}},
        "expected": {"0x93d": (0x962, PBS, 0x2f, 2)},
    },
    "pbs_typec": {
        "windows": ["5dd8:5e58", "790f:799d"], "entries": {"0x5dd8": None, "0x790f": None},
        "reader_sites": {"0x7929": {"argument": 5, "size": 384, "store": PBS}},
        "readers": {"0x78b1": {"argument": 0, "abi": "ia32_fastcall", "size": 384, "store": PBS}},
        "expected": {"0x5dd8": (0x5de6, PBS, 0xbb, 1), "0x790f": (0x7934, PBS, 0x2f, 2)},
    },
    "pmf_pei": {
        "windows": ["284:2cc"], "entries": {"0x284": 0x17c},
        "reader_sites": {"0x2a4": {"argument": 5, "size": 341, "store": "VS:decoded-main:db6f83"}},
        "expected": {"0x284": (0x2ad, "VS:decoded-main:db6f83", 0, 1)},
    },
    "pxe_uri_gate": {
        "windows": ["1eef:1f56"], "entries": {"0x1eef": 0x80},
        "readers": {"0x6624": {"argument": 3, "size": 64, "store": "V56-HTTP-URI-LIST",
                               "output": "allocated_pointer"}},
        "expected": {"0x1eef": (0x1f4b, "V56-HTTP-URI-LIST", 0, 2)},
    },
    "aod_dxe_routes": {
        "windows": ["9dc9:9e06", "9e55:9e92"], "entries": {"0x9dc9": 0x90, "0x9e55": 0x90},
        "readers": {"0x6ae0": {"argument": 1, "size": 0x312, "store": "VS:decoded-main:df3009",
                               "output": "allocated_pointer"}},
        "expected": {"0x9dc9": (0x9dfd, "VS:decoded-main:df3009", 0x38, 1),
                     "0x9e55": (0x9e89, "VS:decoded-main:df3009", 0x39, 1)},
    },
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
        for field in path.get("field_to_pcd", []):
            require(field["question"] in path["records"] and field["pcd"] in path["records"]
                    and records[field["question"]].get("byte_offset") == field["offset"]
                    and "token" in records[field["pcd"]]
                    and any(start <= field["rva"] < end for location in path["locations"]
                            for start, end in location["windows"]),
                    f"unbound field-to-PCD edge in {path['id']}")
        for access in path.get("variable_access", []):
            require(path["status"] == "STATIC_VERIFIED" and access["store"] in records
                    and access["operation"] in {"probe", "read", "write"}
                    and any(location["module"] == access["module"]
                            and any(start <= access["rva"] < end for start, end in location["windows"])
                            for location in path["locations"]),
                    f"unbound variable call in {path['id']}")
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
        for artifact in row.get("historical_artifacts", []):
            source = (ROOT / artifact).resolve()
            require(source.is_relative_to(ROOT) and source.is_file(), "missing historical evidence artifact")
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
    direct = {}
    for path in tables["paths"]:
        direct[path["id"]] = questions.intersection(path.get("records", []))
    for path, expected in direct.items():
        inherited = [row for row in lifecycle["decisions"] if row.get("inherited_from") == path]
        linked = {q for row in inherited for q in row["questions"]}
        require(expected <= linked, f"missing inherited direct references in {path}")
        require(all(row["status"] == records[path]["status"] and path in row["evidence"]
                    for row in inherited), f"inherited evidence scope changed in {path}")
    for edge in lifecycle["dependencies"]:
        require(edge["producer"] in records and edge["consumer"] in records, "unknown dependency edge")
    # Keep later review notes separate from accepted paths and baseline metrics.
    reviews = read(DATABASE / "stage57/scope-reviews.json")
    seen = set()
    for review in reviews:
        require(review["id"] not in seen and review["id"] not in records
                and review["status"] == "NEEDS_REVIEW" and review["note"]
                and review["questions"] and set(review["questions"]) <= questions
                and all(records[records[q]["package"]]["module"] == review["module"]
                        for q in review["questions"])
                and all(k in records for k in review["related"])
                and all(0 <= rva < records[review["module"]]["image_size"]
                        for rva in review["function_rvas"]), "unbound scope review")
        seen.add(review["id"])
    tables["scope_reviews"] = reviews
    return tables, records, lifecycle, paths


def check_query_joins(tables, records, lifecycle, paths):
    all_paths = tables["paths"] + paths
    sources = query("Q:decoded-main:df4fa8", tables, records, lifecycle, all_paths)
    require({"S55-AOD-PCD", "S55-NBIO-SMU", "V55-TJ-PCD"} <= sources["evidence"].keys(),
            "AOD inherited lifecycle query lost evidence")
    reported = query("Q:decoded-main:df57f8", tables, records, lifecycle, all_paths)
    require(reported["observation_roles"].get("O55-AOD-BYTE4") == "direct"
            and reported["observation_roles"].get("O55-CRB") != "direct",
            "owner observation lost its original scope")
    wwan = query("Q:decoded-main:d98eb8", tables, records, lifecycle, all_paths)
    require(any(r["id"] == "U56-PBS-DELIVERY" for r in wwan["open"]), "missing linked blocker")
    coordinate = reverse_lookup("field", wwan["declared_coordinate"], tables, records, lifecycle, all_paths)
    require(coordinate["declared_question_ids"] == coordinate["reviewed_path_question_ids"]
            == ["Q:decoded-main:d98eb8"], "exact field reverse join")
    store = reverse_lookup("variable", "Setup", tables, records, lifecycle, all_paths)
    require({"V55-SETUP", "VS:decoded-main:ed5c8d", "VS:decoded-main:f0870d"} <= set(store["matched_records"]),
            "both Setup declarations must retain their distinct IDs")
    require("Q:decoded-main:d98eb8" not in store["reviewed_path_question_ids"], "distinct store aliases")
    raid = query("Q:decoded-main:e59ba9", tables, records, lifecycle, all_paths)
    require(raid["unscoped_checkpoints"]["consumer_acceptance"] == "UNKNOWN", "RAID scope inflated")
    require(any(note["id"] == "S57-RAID-PACKAGES" for note in raid["scope_reviews"]),
            "missing RAID package review")
    create = query("Q:decoded-main:e59dbe", tables, records, lifecycle, all_paths)
    require({r["id"] for r in create["scope_reviews"]} >=
            {"S57-RAID-CREATE-REFS", "S57-RAID-CACHE"}, "missing create context")
    for rva, question, review in (
            (0x13618, "e5e861", "S57-RAID-DISK-CHOICES"),
            (0x13e0c, "e5e881", "S57-RAID-DISK-CHOICES"),
            (0x173ec, "e59e2a", "S57-RAID-PACKED-KEYS"),
            (0x17288, "e59cbf", "S57-RAID-ARRAY-SIZE"),
            (0x17cac, "e59c97", "S57-RAID-ARRAY-SIZE"),
            (0xacdc, "e5f1c1", "S57-RAID-COMPATIBILITY"),
            (0xa960, "e59ba9", "S57-RAID-COMPATIBILITY"),
            (0x1c344, "e59dbe", "S57-RAID-RECORD-RESULT"),
            (0x10c8c, "e5e861", "S57-RAID-CONTEXT"),
            (0x2b8c8, "e59ba9", "S57-RAID-CONTEXT"),
            (0x115d0, "e59dbe", "S57-RAID-PROVIDERS"),
            (0x2b540, "e59d85", "S57-RAID-PROVIDERS"),
            (0x20e34, "e59cf9", "S57-RAID-HEADER"),
            (0x24e1c, "e59d64", "S57-RAID-HEADER"),
            (0xa43c, "e59ba9", "S57-RAID-IMPORT-DISPLAY"),
            (0x23420, "e59d85", "S57-RAID-IMPORT-DISPLAY"),
            (0x9a6c, "e5e801", "S57-RAID-ELIGIBILITY"),
            (0x13044, "e5e8c1", "S57-RAID-ELIGIBILITY"),
            (0x1e620, "e59ba9", "S57-RAID-INNER-RESULT"),
            (0x23f78, "e59d64", "S57-RAID-OUTPUT-RECORD"),
            (0x266f8, "e59cf9", "S57-RAID-OUTPUT-RECORD")):
        by_function = reverse_lookup("function", f"PE:decoded-main:e06440@{rva:#x}", tables,
                                     records, lifecycle, all_paths)
        by_question = query("Q:decoded-main:" + question, tables, records, lifecycle, all_paths)
        require(all(review in {row["id"] for row in result["scope_reviews"]}
                    for result in (by_question, by_function)), "missing paired RAID review")
    routing = reverse_lookup("function", "PE:decoded-main:e06440@0x197e8", tables, records,
                             lifecycle, all_paths)
    require(any(r["id"] == "S57-RAID-CONFIG-NAMES" for r in routing["scope_reviews"]),
            "missing name routing context")
    callback = reverse_lookup("function", "PE:decoded-main:e06440@0x19a40", tables, records,
                              lifecycle, all_paths)
    require({r["id"] for r in callback["scope_reviews"]} >= {
        "S57-RAID-PACKAGES", "S57-RAID-ARRAY", "S57-RAID-DISK", "S57-RAID-CONTROLLER"},
        "missing RAID callback review")
    result = reverse_lookup("consumer", "GOP mode list", tables, records, lifecycle, all_paths)
    require(result["reviewed_path_question_ids"] == ["Q:decoded-main:d9a29c"]
            and result["related_path_ids"] == ["S56-PBS-EDP"], "GOP consumer reverse join")
    result = reverse_lookup("pcd", "7788adf0-9788-4a3f-83fa-cb512e7cf8dd:0x41284",
                            tables, records, lifecycle, all_paths)
    require("Q:decoded-main:df4fa8" in result["reviewed_path_question_ids"], "PCD reverse join")
    result = reverse_lookup("function", "PE:decoded-main:d1da8c@0x1ce8", tables, records,
                            lifecycle, all_paths)
    require(result["related_path_ids"] == ["S56-D3-UPEP"]
            and len(result["reviewed_path_question_ids"]) == 4, "CPM function reverse join")
    result = reverse_lookup("protocol", "AcpiTable", tables, records, lifecycle, all_paths)
    require({"S56-CAMERA-SSDT", "S56-D3-UPEP"} <= set(result["related_path_ids"]), "ACPI protocol join")
    result = reverse_lookup("variable", "HTTP_BOOT_URI_LIST", tables, records, lifecycle, all_paths)
    require({(r["operation"], r["rva"]) for r in result["verified_variable_access"]}
            >= {("read", 0x1f0a), ("write", 0x1cc3), ("write", 0x1ce4)}, "URI-list access join")
    result = reverse_lookup("variable", "PmfSetupVar", tables, records, lifecycle, all_paths)
    require(len(result["reviewed_path_question_ids"]) == 139
            and {r["rva"] for r in result["verified_variable_access"]} == {0xd6e, 0xdc5, 0xe23},
            "PMF field and variable access joins")
    cloud = query("Q:decoded-main:ed62c1", tables, records, lifecycle, all_paths)
    require({"S56-CBMR-PRODUCERS", "S56-CBMR-OPTION-WRITE", "S56-CBMR-TITLE-DISPATCH",
             "S56-CBMR-OPTION-REMOVE"} <= cloud["evidence"].keys()
            and cloud["unscoped_checkpoints"]["retention"] == "UNKNOWN", "Cloud producer scope")
    for name, writes in [("Boot%04x", {0x1cb44, 0x1d465}), ("BootOrder", {0x1cd0f, 0x1b235})]:
        result = reverse_lookup("variable", name, tables, records, lifecycle, all_paths)
        require({(r["operation"], r["rva"]) for r in result["verified_variable_access"]}
                == {("probe", 0x1cda1), ("read", 0x1cde7)} | {("write", rva) for rva in writes},
                "named or generated variable write join")
    boot_order = reverse_lookup("variable", "BootOrder", tables, records, lifecycle, all_paths)
    require({r.get("caller_rva") for r in boot_order["verified_variable_access"] if r["operation"] == "read"}
            == {0x1b0b5, 0x232fe}, "BootOrder read lost one of its native callers")
    ip6 = reverse_lookup("variable", "V56-IP6-INTERFACE-CONFIG", tables, records, lifecycle, all_paths)
    require({(r["operation"], r["rva"]) for r in ip6["verified_variable_access"]}
            == {("write", 0x79f2), ("probe", 0x76f5), ("read", 0x7748), ("write", 0x786a)},
            "IPv6 dynamic variable identity lost")
    aod_snapshot = reverse_lookup("variable", "AodSetupStxLast", tables, records, lifecycle, all_paths)
    require({(r["operation"], r["rva"]) for r in aod_snapshot["verified_variable_access"]}
            == {("write", 0x6cc8), ("write", 0x20ec)}, "AOD snapshot writers lost phase separation")
    aod_mode = query("Q:decoded-main:df5479", tables, records, lifecycle, all_paths)
    require("S56-AOD-SMM-PROFILE-OVERRIDE" in aod_mode["evidence"]
            and aod_mode["unscoped_checkpoints"]["retention"] == "UNKNOWN", "AOD working overwrite scope")
    details = breakdown(tables, records, lifecycle, all_paths)
    front = records["I55-10ec710"]
    require("S56-FRONT-ENROLLMENT" in front["registration_paths"]
            and front["supported_entry"] == front["runtime_visibility"] == "UNKNOWN", "Front Page evidence scope")
    mirror = reverse_lookup("function", "PE:decoded-main:87d168@0x5cb0", tables, records, lifecycle, all_paths)
    require(mirror["related_path_ids"] == ["S56-SYSTEMCONFIG-HII-MIRROR"]
            and not mirror["verified_variable_access"], "SystemConfig memory route is distinct from a variable service call")
    routers = reverse_lookup("pcd", f"{FCH_NAMESPACE}:0xfc040", tables, records, lifecycle, all_paths)
    require({"S56-CBS-USB4-PCD-OVERRIDES", "S56-PBS-FCH-TYPEC"} <= set(routers["related_path_ids"]),
            "shared USB4 router token lost a verified writer")
    require(routers["reviewed_path_question_ids"] == ["Q:decoded-main:1ae517f", "Q:decoded-main:d997e9"],
            "USB4 token acquired unrelated questions from a grouped path")
    usb4 = query("Q:decoded-main:1ae511f", tables, records, lifecycle, all_paths)
    require({"S56-CBS-PEI-AMDSETUP-READER", "S56-USB4-PRE-CM-CONSUMERS"} <= usb4["evidence"].keys()
            and usb4["unscoped_checkpoints"]["consumer_acceptance"] == "UNKNOWN", "USB4 scope")
    require(set(details["by_varstore_declaration"]) == {r["id"] for r in tables["varstores"]},
            "per-declaration breakdown lost a VarStore")
    require(details["by_varstore_declaration"]["VS:decoded-main:b9f383"]["questions_by_axis"]
            ["scoped_ignored_value"] == 6, "IPv6 ignored field scope lost")
    return "PASS"


def candidate_audit(work, tables, records, paths):
    report = build_report(work, tables, records, paths)
    checks = {
        ("S56-PBS-AUDIO", 0x3e9, 0x43, 1),
        ("S56-PBS-AUDIO", 0x491, 0xe6, 1),
        ("S56-PBS-WWAN", 0x718, 0xa5, 1),
        ("S56-PBS-CAMERA", 0x707, 0xeb, 2),
        ("S56-PBS-CAMERA", 0x768, 0xd3, 1),
        ("S56-PBS-EDP", 0xa0f, 0xce, 1),
        ("S56-PBS-D3COLD", 0x12cb, 0x7e, 1),
        ("S56-PBS-D3COLD", 0x12dc, 0xf5, 1),
        ("S56-PBS-D3COLD", 0x12e6, 0xf6, 1),
    }
    readers = report["readers"]
    uses = [(r["reader_evidence"], u) for r in readers for c in r["calls"] for u in c["uses"]]
    actual = {(key, use["rva"], use["byte_offset"], use["width"]) for key, use in uses
              if use["kind"] == "read" and use["exact_declared_questions"]}
    require(checks <= actual, "candidate scanner missed an audited example")
    require({r["varstore"] for r in report["declarations"]} == {s["id"] for s in tables["varstores"]},
            "candidate scanner lost a VarStore declaration")
    return {"status": "CANDIDATE", "limits": report["limits"],
            "varstore_declarations": len(report["declarations"]),
            "reader_seeds": len(readers), "fixed_frame_calls": sum(len(r["calls"]) for r in readers),
            "unresolved_argument_calls": sum(len(r["unresolved_argument_call_rvas"]) for r in readers),
            "candidate_uses": len(uses),
            "exact_question_matches": len({q for _, u in uses for q in u["exact_declared_questions"]}),
            "audited_candidate_replays": len(checks),
            "report_sha256": sha((json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode())}


def interface_literal_audit(work, tables, records):
    root_guid = UUID("e0ba9b98-dd2d-4434-bb94-599cc9e4305d").bytes_le
    cbmr = records["IF56-CbmrApp"]["module"]
    app_guid = UUID(records[cbmr]["ffs_guid"]).bytes_le
    needles = {
        "front_page_vendor_path": bytes.fromhex("01041400") + root_guid + bytes.fromhex("7fff0400"),
        "front_page_vendor_guid": root_guid,
        "cbmr_app_file_guid": app_guid,
    }
    found = {key: [] for key in needles}
    for module in tables["modules"]:
        path = work / "inventory/local-only/pe" / (module["sha256"] + ".efi")
        binary = path.read_bytes()
        require(sha(binary) == module["sha256"], "wrong interface scan input PE")
        for key, needle in needles.items():
            start = 0
            while (offset := binary.find(needle, start)) >= 0:
                found[key].append({"module": module["id"], "pe_offset": offset})
                start = offset + 1
    front = "PE:decoded-main:f14c28"
    bds = "PE:decoded-main:13ac30"
    expected = {
        "front_page_vendor_path": {(bds, 0x35040), (front, 0x1d8688)},
        "front_page_vendor_guid": {(bds, 0x35044), (front, 0x1d868c)},
        "cbmr_app_file_guid": {(cbmr, 0x8c80)},
    }
    for key, hits in found.items():
        require({(h["module"], h["pe_offset"]) for h in hits} == expected[key],
                f"interface literal inventory changed for {key}")
    return {"scope": "Exact on-disk PE literal search; assembled paths and other dispatch roots remain open.",
            "images": len(tables["modules"]), "hits": found}


def check_hii_tokens(paths, records, work):
    checked = []
    packages = {}
    for path in paths:
        for anchor in path.get("hii_token_checks", []):
            key = anchor["module"]
            if key not in packages:
                module = records[key]
                raw = (work / "inventory/local-only/pe" / (module["sha256"] + ".efi")).read_bytes()
                require(sha(raw) == module["sha256"], "wrong HII token input")
                packages[key] = raw, {(pkg["offset"], pkg.get("language")): tokens
                                      for pkg, tokens in scan_hii_strings(raw) if tokens}
            raw, by_location = packages[key]
            tokens = by_location[anchor["package_pe_offset"], anchor["language"]]
            offset, width, encoding = tokens[anchor["token"]]
            require(string_value(raw, (offset, width, encoding)) == anchor["text"],
                    f"original HII token disagreement in {path['id']}")
            checked.append(dict(anchor, path=path["id"], pe_offset=offset, length=width,
                                sha256=sha(raw[offset:offset + width])))
    return checked


def flow_audit(scope, module, binary, export, checker):
    program = load_pcode(export)
    base, width, *_, code = program
    require(base == module["image_base"] and width == (4 if module["machine"] == 0x14c else 8),
            "p-code coordinate or architecture disagrees")
    lengths = checker.widths(module, binary, [(rva, rva + size) for rva, (size, _) in code.items()])
    require(all(end - start == length for (start, end), length in lengths.items()),
            "LLVM length disagrees with Ghidra raw p-code export")
    result = trace_pcode(program, scope)
    for entry, (rva, store, address, width) in scope["expected"].items():
        outcomes = result["entries"][entry]
        origins = tuple((store, offset) for offset in range(address, address + width))
        require(any(e["rva"] == rva and e["kind"] == "read" and e["origins"] == origins
                    and e["width"] == width for e in outcomes["success"]["events"]),
                f"reader origin or offset disagreement at {rva:#x}")
        require(all(not v["events"] for outcome, v in outcomes.items() if outcome != "success"),
                f"unexpected source attribution after non-success at {rva:#x}")
    return dict(result, exported_sha256=sha(export.read_bytes()), instructions=len(code),
                scope={k: v for k, v in scope.items() if k != "expected"})


def pcode(work, records, headless, rea_scripts, output, library):
    projects = output.with_suffix(".projects")
    projects.mkdir()
    seed = projects / "raid-seeds.tsv"
    seed.write_text("0x30a3c\tfunction\n0x30a60\tfunction\n0x30a84\tfunction\n")
    checker = LengthChecker(library)
    results = {}
    for scope, (key, count) in FIXTURES.items():
        module = records[key]
        path = work / "inventory/local-only/pe" / (module["sha256"] + ".efi")
        binary = path.read_bytes()
        require(sha(binary) == module["sha256"], "wrong p-code input")
        args = [str(headless), str(projects), scope, "-import", str(path), "-readOnly", "-noanalysis",
                "-max-cpu", "2", "-scriptPath", f"{rea_scripts};{ROOT / 'scripts'}"]
        if scope == "raid":
            args.extend(["-preScript", "ReaGhidraApplySeeds.java", str(seed)])
        args.extend(["-postScript", "Stage56DecisionAudit.java", scope])
        flow = FLOW_SCOPES.get(scope)
        if flow:
            export = projects / f"{scope}.pcode"
            args.extend(["-postScript", "SetupPcodeExport.java", str(export), *flow["windows"]])
        proc = subprocess.run(args, check=True, capture_output=True, text=True, timeout=240)
        (projects / f"{scope}.log").write_text(proc.stdout + proc.stderr)
        match = re.findall(rf"STAGE56_DECISIONS {scope} (\d+)\b", proc.stdout)
        require(match == [str(count)], f"p-code fixture failed for {scope}; see {scope}.log")
        results[scope] = {"module": key, "input_sha256": module["sha256"], "fixtures": count}
        if flow:
            results[scope]["candidate_flow"] = flow_audit(flow, module, binary, export, checker)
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
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--question", help="exact IFR question or internal field ID")
    mode.add_argument("--metrics", action="store_true")
    mode.add_argument("--breakdown", action="store_true", help="deduplicated coverage by store and tagged subsystem")
    mode.add_argument("--lookup", nargs=2, metavar=("KIND", "KEY"),
                      help="reverse join by variable, field, question, formset, module, function, pcd, protocol, hob, consumer, or endpoint")
    parser.add_argument("--work", type=Path)
    parser.add_argument("--fd", type=Path)
    parser.add_argument("--llvm-library", type=Path)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--headless", type=Path)
    parser.add_argument("--rea-ghidra-scripts", type=Path)
    args = parser.parse_args()
    tables, records, lifecycle, paths = load_database()
    all_paths = tables["paths"] + paths
    if args.question is not None:
        print(json.dumps(query(args.question, tables, records, lifecycle, all_paths), indent=2))
        return
    if args.lookup:
        kind, key = args.lookup
        if kind not in {"variable", "field", "question", "formset", "module", "function",
                        "pcd", "protocol", "hob", "consumer", "endpoint"}:
            parser.error("unknown lookup kind")
        print(json.dumps(reverse_lookup(kind, key, tables, records, lifecycle, all_paths), indent=2))
        return
    if args.breakdown:
        print(json.dumps(breakdown(tables, records, lifecycle, all_paths), indent=2))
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
    main_bytes = (work / "decoded-main.bin").read_bytes()
    require(sha(main_bytes) == inventory["streams"]["decoded-main"]["sha256"],
            "wrong decoded stream")
    audit = decode_windows(work, paths, records, args.llvm_library.resolve())
    report = {"status": "OFFLINE_TESTED", "path_audit": audit, "metrics": counts,
              "query_join_checks": check_query_joins(tables, records, lifecycle, paths),
              "hii_token_audit": check_hii_tokens(paths, records, work),
              "field_candidates": candidate_audit(work, tables, records, paths),
              "interface_literals": interface_literal_audit(work, tables, records),
              "bounded_pcode": {"status": "NOT_RUN"}}
    if args.fd:
        databases = pcd_databases(main_bytes, args.fd.read_bytes(), inventory)
        report["fch_pcd_defaults"] = scoped_pcd_defaults(databases, FCH_NAMESPACE, FCH_PCD)
        report["usb4_pcd_defaults"] = scoped_pcd_defaults(databases, FCH_NAMESPACE, USB4_PCD)
        report["usb4_dxe_delay_default"] = scoped_pcd_defaults(
            {"decoded-main": databases["decoded-main"]}, AMD_NAMESPACE, {0xb40003: ("UINT32", 1)})
    else:
        for field in ("fch_pcd_defaults", "usb4_pcd_defaults", "usb4_dxe_delay_default"):
            report[field] = {"status": "NOT_RUN"}
    report["camera_tables"] = camera_tables(main_bytes, records, work)
    report["upep_table"] = upep_table(main_bytes, records)
    store_survey = survey(work, tables)
    report["store_literal_survey"] = {
        "status": store_survey["status"], "scope": store_survey["scope"],
        "machines": store_survey["machines"],
        "sha256": sha((json.dumps(store_survey, ensure_ascii=False, indent=2) + "\n").encode()),
        "records": {i: {"name_and_guid": sum(bool(m["name_offsets"] and m["guid_offsets"])
                                               for m in row["modules"]),
                        "name_only": sum(bool(m["name_offsets"] and not m["guid_offsets"])
                                         for m in row["modules"]),
                        "guid_only": sum(bool(m["guid_offsets"] and not m["name_offsets"])
                                         for m in row["modules"])}
                    for i, row in store_survey["records"].items()},
    }
    if args.headless:
        report["bounded_pcode"] = {"status": "OFFLINE_TESTED",
                                   "scopes": pcode(work, records, args.headless.resolve(),
                                                   args.rea_ghidra_scripts.resolve(), args.report.resolve(),
                                                   args.llvm_library.resolve())}
    write(args.report, report)
    total = sum(len(location["ranges"]) for path in audit for location in path["locations"])
    print(f"Stage 56 checked {len(audit)} native paths across {total} instruction windows.")


if __name__ == "__main__":
    main()
