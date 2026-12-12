#!/usr/bin/env python3
"""Search Stage 57 candidate indexes without loading their details by hand."""

import argparse
import gzip
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
STAGE57 = ROOT / "evidence/setup/stage57"
QUEUE = ROOT / "evidence/setup/review-queue"

KEYS = {
    "package": re.compile(r"^(package|package_ids)$"),
    "module": re.compile(r"^(module|module_name|source_module|source_module_name)$"),
    "function": re.compile(r"^(function|function_name|function_names|function_entry_rva|entry_rva)$"),
    "rva": re.compile(r"(^rva$|_rva$|^call_rva$|^reader_rva$)"),
    "guid": re.compile(r"guid"),
    "protocol": re.compile(r"protocol"),
    "variable": re.compile(r"(variable|varstore|^name$)"),
    "field": re.compile(r"(^field|field_|coordinate|byte_offset|bit_offset)"),
    "question": re.compile(r"(^question|question_|^prompt$)"),
    "formset": re.compile(r"formset"),
    "pcd": re.compile(r"pcd"),
    "consumer": re.compile(r"consumer"),
    "unresolved": re.compile(r"(unresolved|^issue$|^category$|^reason$|unsupported)"),
}


def source_files():
    selected = [
        STAGE57 / "layout-review.json",
        ROOT / "verification/stage57-variable-discovery.json.gz",
        ROOT / "verification/stage57-field-candidates.json.gz",
        STAGE57 / "protocol-candidates.json.gz",
        STAGE57 / "guid-reference-index.json.gz",
        STAGE57 / "variable-access-review.json.gz",
        STAGE57 / "unresolved-site-review.json.gz",
        STAGE57 / "ifr-condition-index.json.gz",
        STAGE57 / "field-review-index.json.gz",
        STAGE57 / "hidden-interface-candidates.json.gz",
        STAGE57 / "coverage.json",
        QUEUE / "index.json",
    ]
    selected.extend(sorted(QUEUE.glob("packet-*.json.gz")))
    selected.extend(sorted((ROOT / "evidence/setup").glob("*.json")))
    return [path for path in selected if path.is_file()]


def primitive(value):
    if value is None or isinstance(value, (str, int, float, bool)):
        return [str(value)] if value is not None else []
    if isinstance(value, list):
        out = []
        for item in value:
            out.extend(primitive(item))
        return out
    if isinstance(value, dict):
        out = []
        for item in value.values():
            out.extend(primitive(item))
        return out
    return []


def matches_key(key, item, pattern, ancestors, query_type):
    if pattern.search(key) and (query_type != "variable" or key != "name"):
        return True
    if query_type == "variable" and key == "name":
        for record in reversed(ancestors):
            ident = str(record.get("id", ""))
            if ident.startswith(("VS:", "V57-", "RVAR:")) or "candidate_types" in record:
                return True
    if query_type == "pcd" and key == "name" and isinstance(item, str):
        if re.search(r"\bPcd[A-Za-z0-9_]+\b", item):
            return True
            if "declared_storage" in record or "varstore" in record:
                return True
    return False


def walk(value, pattern, pointer="", ancestors=(), query_type=None):
    if isinstance(value, dict):
        chain = ancestors + (value,)
        for key, item in value.items():
            child = f"{pointer}/{key.replace('~', '~0').replace('/', '~1')}"
            if matches_key(key, item, pattern, chain, query_type):
                yield key, item, child, chain
            yield from walk(item, pattern, child, chain, query_type)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from walk(item, pattern, f"{pointer}/{index}", ancestors, query_type)


def preview(chain):
    result = {}
    selected = ("id", "name", "module", "module_name", "sha256", "site_rva", "rva",
                "function_name", "function_entry_rva", "guid", "protocol_names",
                "variable_name", "question_id", "prompt", "formset", "formset_title",
                "issue", "category", "field_id", "packet_id", "status")
    for record in reversed(chain):
        for key in selected:
            if key in record and key not in result:
                result[key] = record[key]
    if str(result.get("id", "")).startswith("S57-LAYOUT-"):
        for name in ("package_ids", "note", "unresolved", "report", "verification"):
            result[name] = chain[-1][name]
    return result


def search(key, value, limit):
    pattern = KEYS[key]
    needle = value.casefold()
    results, seen = [], set()
    for path in source_files():
        try:
            if path.suffix == ".gz":
                with gzip.open(path, "rt", encoding="utf-8") as stream:
                    data = json.load(stream)
            else:
                data = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        for name, item, pointer, chain in walk(data, pattern, query_type=key):
            values = primitive(item)
            if key == "pcd":
                values = [token for value in values for token in re.findall(r"\bPcd[A-Za-z0-9_]+\b", value)]
            for candidate in values:
                if key == "rva":
                    try:
                        if int(candidate, 0) != int(value, 0):
                            continue
                    except ValueError:
                        continue
                elif needle not in candidate.casefold():
                    continue
                record = preview(chain)
                identity = (str(path.relative_to(ROOT)), pointer, json.dumps(record, sort_keys=True))
                if identity in seen:
                    break
                seen.add(identity)
                results.append({"source": path.relative_to(ROOT).as_posix(),
                                "json_pointer": pointer, "matched_key": name,
                                "matched_value": candidate, "record": record})
                break
    return results[:limit], len(results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("key", choices=sorted(KEYS))
    parser.add_argument("value", help="case-insensitive substring; RVA accepts decimal or 0x prefix")
    parser.add_argument("--limit", type=int, default=50)
    args = parser.parse_args()
    rows, count = search(args.key, args.value, args.limit)
    print(json.dumps({"key": args.key, "query": args.value, "match_count": count,
                      "returned": len(rows), "results": rows}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
