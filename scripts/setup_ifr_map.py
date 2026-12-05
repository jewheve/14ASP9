#!/usr/bin/env python3
"""Catalog structural HII/IFR evidence from the pinned PSCN24WW extraction."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
import lzma
from pathlib import Path
from struct import unpack_from
from uuid import UUID
import zlib

from dependency_xrefs import locate, rva_to_file
from hii_inventory import scan as previous_forms_scan
from hii_string_inventory import scan as string_scan
from prepare_inventory import checked

ROOT = Path(__file__).resolve().parents[1]
BINARY_STATUS = "STATIC_VERIFIED"
CONDITIONS = {0x0A: "SuppressIf", 0x10: "NoSubmitIf", 0x11: "InconsistentIf",
              0x19: "GrayOutIf", 0x1E: "DisableIf", 0x63: "WarningIf"}
QUESTIONS = {5: "OneOf", 6: "CheckBox", 7: "Numeric", 8: "Password", 12: "Action",
             15: "Ref", 26: "Date", 27: "Time", 28: "String", 35: "OrderedList"}
VALUE_TYPES = ["uint8", "uint16", "uint32", "uint64", "boolean", "time", "date",
               "string_id", "other", "undefined", "action", "buffer", "ref"]
VALUE_WIDTHS = {0: 1, 1: 2, 2: 4, 3: 8, 4: 1, 5: 3, 6: 4, 7: 2, 10: 2, 12: 22}
# En-US package starts identified by the native SetupUtility registration table
# and the audited local package-add calls (PE RVAs are recorded in paths.json).
CODE_STRING_PACKAGES = {
    0xed5c28: 0xeca378, 0xed7798: 0xeca378, 0xed89f8: 0xeca378,
    0xeda928: 0xeca378, 0xedbae8: 0xeca378, 0xf086a8: 0xefabe8,
    0xf098f8: 0xefabe8, 0xf0b628: 0xefabe8, 0xf0d308: 0xefabe8,
    0x10ec70c: 0xf1d06c, 0x472ba0: 0x472d20, 0x11a3e28: 0x11a3768,
    0x3e9334: 0x3e8e14, 0xcb34bc: 0xcb2d5c,
    0xd12484: 0xd11b14, 0xd12714: 0xd12844,
    0xe583c4: 0xe49db4, 0xe5ffc4: 0xe600c4,
}
EXTRA_WRAPPERS = {
    "SetupUtility": [0x2e330, 0x65b70],
    "FrontPageDxe": [0x8440],
    "DeviceManagerDxe": [0xac40, 0xb050],
    "BootMaintDxe": [0x735a0, 0x1b240],
    "L05DxeServiceBody": [0x9880],
}
BIT_STORE = "82ddd68b-9163-4187-9b27-20a8fd60a71d"
EXPR = {
    0x12: "EqIdVal", 0x13: "EqIdId", 0x14: "EqIdList", 0x15: "And", 0x16: "Or",
    0x17: "Not", 0x20: "ToLower", 0x21: "ToUpper", 0x22: "Map", 0x28: "Version",
    0x29: "End", 0x2A: "Match", 0x2B: "Get", 0x2C: "Set", 0x2F: "Equal",
    0x30: "NotEqual", 0x31: "GreaterThan", 0x32: "GreaterEqual", 0x33: "LessThan",
    0x34: "LessEqual", 0x35: "BitwiseAnd", 0x36: "BitwiseOr", 0x37: "BitwiseNot",
    0x38: "ShiftLeft", 0x39: "ShiftRight", 0x3A: "Add", 0x3B: "Subtract",
    0x3C: "Multiply", 0x3D: "Divide", 0x3E: "Modulo", 0x3F: "RuleRef",
    0x40: "QuestionRef1", 0x41: "QuestionRef2", 0x42: "Uint8", 0x43: "Uint16",
    0x44: "Uint32", 0x45: "Uint64", 0x46: "True", 0x47: "False", 0x48: "ToUint",
    0x49: "ToString", 0x4A: "ToBoolean", 0x4B: "Mid", 0x4C: "Find", 0x4D: "Token",
    0x4E: "StringRef1", 0x4F: "StringRef2", 0x50: "Conditional", 0x51: "QuestionRef3",
    0x52: "Zero", 0x53: "One", 0x54: "Ones", 0x55: "Undefined", 0x56: "Length",
    0x57: "Dup", 0x58: "This", 0x59: "Span", 0x5E: "Catenate", 0x5F: "Guid",
    0x60: "Security", 0x64: "Match2",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_text())


def write(path, records):
    """Each array record occupies one line for review and partial retrieval."""
    if isinstance(records, list):
        lines = [json.dumps(r, ensure_ascii=False, separators=(",", ":")) for r in records]
        content = "[\n" + ",\n".join(lines) + "\n]\n"
    else:
        content = json.dumps(records, ensure_ascii=False, indent=2) + "\n"
    path.write_text(content, encoding="utf-8")


def integer(data):
    return int.from_bytes(data, "little")


def u16(data, offset):
    return unpack_from("<H", data, offset)[0]


def guid(data):
    return str(UUID(bytes_le=data))


def record_id(kind, stream, offset):
    return f"{kind}:{stream}:{offset:x}"


def module_id(image):
    return record_id("PE", image["stream"], image["offset"])


def original_streams(work, fd):
    sources = read(ROOT / "firmware/SOURCES.json")
    streams = {"FD": checked(fd.read_bytes(), sources["fd"]["sha256"]),
               "decoded-main": checked((work / "decoded-main.bin").read_bytes(),
                                       read(work / "main-independent.json")["input"]["sha256"])}
    for carrier in read(work / "amd-pei-index.json")["carriers"]:
        parent = streams[carrier["parent"]]
        start = carrier["offset"]
        checked(parent[start:start + carrier["section_size"]], carrier["carrier_sha256"])
        start = carrier["data_offset"]
        packed = parent[start:start + carrier["compressed_size"]]
        if carrier["guid"] == "991efac0-e260-416b-a4b8-3b153072b804":
            decoder = zlib.decompressobj()
        else:
            decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=128 * 1024**2)
        data = decoder.decompress(packed, carrier["decoded_size"] + 1)
        if not decoder.eof or decoder.unused_data or len(data) != carrier["decoded_size"]:
            raise ValueError("invalid carrier framing")
        checked(data, carrier["decoded_sha256"])
        previous = streams.setdefault(carrier["child"], data)
        if previous != data:
            raise ValueError("duplicate carrier disagreement")
    return streams


def walk_ifr(data, first, end):
    """Return each instruction's enclosing scopes and each opener's closing index."""
    stack, rows, closing = [], [], {}
    while first < end:
        if first + 2 > end:
            raise ValueError("truncated IFR header")
        code, size = data[first:first + 2]
        width, scoped = size & 0x7f, bool(size & 0x80)
        if not 1 <= code <= 0x64 or not 2 <= width <= end - first:
            raise ValueError("invalid IFR opcode or length")
        index = len(rows)
        if code == 0x29:
            if scoped or width != 2 or not stack:
                raise ValueError("unexpected IFR END")
            closing[stack.pop()] = index
        rows.append((first, code, scoped, data[first:first + width], tuple(stack)))
        if scoped:
            stack.append(index)
        first += width
    if stack:
        raise ValueError("unterminated IFR scope")
    return rows, closing


def forms_scan(data):
    # Look for a forms package beginning with a valid scoped FORM_SET header.
    offset = data.find(b"\x02\x0e")
    while offset != -1:
        start = offset - 3
        if start >= 0:
            end = start + integer(data[start:offset])
            if start + 27 <= end <= len(data) and end - start <= 2 * 1024**2:
                try:
                    rows, closing = walk_ifr(data, start + 4, end)
                except ValueError:
                    pass
                else:
                    if all((op != 14 or (n in closing and len(raw) >= 23 and not scope))
                           and (scope or op in (14, 41))
                           for n, (_, op, _, raw, scope) in enumerate(rows)):
                        yield start, end, rows, closing
        offset = data.find(b"\x02\x0e", offset + 1)


def anchored(owner, offset, length):
    result = {}
    if owner:
        result = {"module": module_id(owner), "pe_offset": offset - owner["offset"]}
        _, rva, _ = locate(owner, result["pe_offset"], length)
        if rva is not None:
            result["rva"] = rva
    return result


def bounded_text(data):
    # UCS-2 and the ASCII-invariant subset of SCSU are handled by the caller.
    return data.partition(b"\0")[0].decode("ascii", errors="strict")


def string_value(data, loc):
    offset, width, encoding = loc
    if encoding == "UCS2":
        return data[offset:offset + width - 2].decode("utf-16le", errors="strict")
    raw = data[offset:offset + width - 1]
    if all(c in (9, 10, 13) or 0x20 <= c < 0x80 for c in raw):
        return raw.decode("ascii")
    return None


def operand(op, raw):
    if op in (0x12, 0x13):
        return [u16(raw, 2), u16(raw, 4)]
    if op == 0x14:
        return [u16(raw, 2), [u16(raw, i) for i in range(6, len(raw), 2)]]
    if op in (0x2B, 0x2C):
        return [u16(raw, 2), u16(raw, 4), raw[6]]
    if op in (0x3F, 0x49, 0x4C, 0x59):
        return raw[2]
    if op in (0x40, 0x4E, 0x42, 0x43, 0x44, 0x45):
        return integer(raw[2:])
    if op == 0x51:
        return {"device_path_id": u16(raw, 2), "formset_guid": guid(raw[4:20])} if len(raw) == 20 else None
    if op in (0x5F, 0x60, 0x64) and len(raw) >= 18:
        return guid(raw[2:18])
    return None


def expression(rows, closing, index):
    first = index + 1
    last = closing.get(first, first)
    result = []
    for offset, op, has_scope, raw, _ in rows[first:last + 1]:
        item = [offset, EXPR.get(op, hex(op)), operand(op, raw)]
        if has_scope:
            item.append(True)
        result.append(item)
    return result


def typed_value(kind, payload):
    width = VALUE_WIDTHS.get(kind)
    if width is not None and len(payload) < width:
        raise ValueError("truncated typed IFR value")
    if kind <= 4 or kind in (7, 10):
        return integer(payload[:width])
    if kind == 5:
        return list(payload[:3])
    if kind == 6:
        return [u16(payload, 0), payload[2], payload[3]]
    if kind == 12:
        return [u16(payload, 0), u16(payload, 2), guid(payload[4:20]), u16(payload, 20)]
    return {"length": len(payload), "sha256": sha(payload)} if payload else None


def question_body(row, op, raw, uses_bits):
    if op in (5, 7):
        flags = raw[13]
        width = 4 if uses_bits else 1 << (flags & 3)
        signed = not uses_bits and flags & 0x30 == 0
        bounds = [int.from_bytes(raw[x:x + width], "little", signed=signed and i < 2)
                  for i, x in enumerate(range(14, 14 + 3 * width, width))]
        row.update(type="numeric", flags=flags, range=bounds)
        row.update({"width_bits": flags & 0x3f} if uses_bits else {"width_bytes": width})
    elif op == 6:
        row.update(type="boolean", flags=raw[13], allowed=[0, 1])
        row.update({"width_bits": 1} if uses_bits else {"width_bytes": 1})
        row["checkbox_defaults"] = {"0": int(bool(raw[13] & 1)), "1": int(bool(raw[13] & 2))}
    elif op in (8, 28):
        minimum, maximum = (u16(raw, 13), u16(raw, 15)) if op == 8 else (raw[13], raw[14])
        row.update(type=QUESTIONS[op].lower(), min_chars=minimum, max_chars=maximum,
                   width_bytes=2 * maximum)
        if op == 28:
            row["flags"] = raw[15]
    elif op in (26, 27):
        row.update(type=QUESTIONS[op].lower(), flags=raw[13], width_bytes=4 if op == 26 else 3,
                   storage_flags=raw[13] & 0x30)
    elif op == 35:
        row.update(type="ordered_list", max_containers=raw[13], flags=raw[14])
    elif op == 15:
        if len(raw) not in (13, 15, 17, 33, 35):
            raise ValueError("unrecognized reference layout")
        row["reference"] = {
            "form_id": u16(raw, 13) if len(raw) >= 15 else None,
            "question_id": u16(raw, 15) if len(raw) >= 17 else None,
            "formset_guid": guid(raw[17:33]) if len(raw) >= 33 else None,
            "device_path_id": u16(raw, 33) if len(raw) == 35 else None,
        }
    elif op == 12 and len(raw) >= 15:
        row["question_config_id"] = u16(raw, 13)


def make_ifr_tables(pkg, rows, closing, data, string_records, tables):
    positions, labels = {}, []
    first_in_package = len(tables["formsets"])

    def common(index, prefix, **fields):
        offset, _, _, raw, scopes = rows[index]
        target = record_id(prefix, pkg["stream"], offset)
        rec = dict(id=target, package=pkg["id"], offset=offset, length=len(raw), **fields)
        rec["conditions"] = [positions[n] for n in scopes if rows[n][1] in CONDITIONS]
        tables[{"FS": "formsets", "F": "forms", "Q": "questions", "VS": "varstores",
                "C": "conditions", "IFR": "ifr-extensions"}[prefix]].append(rec)
        positions[index] = target
        return rec

    def label(row, sid, field):
        if sid:
            labels.append((row, sid, field))

    parsed, stores = {}, defaultdict(list)
    for index, (_, op, scoped, raw, scopes) in enumerate(rows):
        active_fs = next((n for n in reversed(scopes) if rows[n][1] == 14), None)
        active_form = next((n for n in reversed(scopes) if rows[n][1] in (1, 0x5D)), None)
        active_q = next((n for n in reversed(scopes) if rows[n][1] in QUESTIONS), None)
        parent = positions.get(active_fs)
        if op == 14:
            classes = [guid(raw[n:n + 16]) for n in range(23, len(raw) - 15, 16)]
            row = common(index, "FS", guid=guid(raw[2:18]), title_id=u16(raw, 18),
                         help_id=u16(raw, 20), flags=raw[22], class_guids=classes)
            if len(classes) != raw[22] & 3 or len(raw) != 23 + 16 * len(classes):
                row["layout"] = "vendor_or_malformed_class_tail"
            label(row, row["title_id"], "title")
            label(row, row["help_id"], "help")
        elif op in (1, 0x5D):
            row = common(index, "F", formset=parent, form_id=u16(raw, 2))
            if op == 1:
                row["title_id"] = u16(raw, 4)
                label(row, row["title_id"], "title")
            else:
                row["methods"] = [{"title_id": u16(raw, n), "guid": guid(raw[n + 2:n + 18])}
                                  for n in range(4, len(raw) - 17, 18)]
                for method in row["methods"]:
                    label(method, method["title_id"], "title")
        elif op in QUESTIONS:
            prompt, help_id, qid, vsid, info = unpack_from("<5H", raw, 2)
            row = common(index, "Q", formset=parent, form=positions.get(active_form),
                         question_id=qid, kind=QUESTIONS[op], prompt_id=prompt, help_id=help_id,
                         varstore_id=vsid, varstore_info=info, question_flags=raw[12])
            bits = any(rows[n][1] == 0x5F and rows[n][3][2:18] == UUID(BIT_STORE).bytes_le
                       for n in scopes)
            question_body(row, op, raw, bits)
            label(row, prompt, "prompt")
            label(row, help_id, "help")
        elif op in (0x24, 0x25, 0x26):
            if op == 0x24:
                name = bounded_text(raw[22:])
                fields = dict(guid=guid(raw[2:18]), varstore_id=u16(raw, 18),
                              size=u16(raw, 20), name=name, kind="buffer")
            elif op == 0x25 or len(raw) == 24:
                fields = dict(guid=guid(raw[4:20]), varstore_id=u16(raw, 2),
                              kind="name_value" if op == 0x25 else "efi_legacy")
                if op == 0x26:
                    fields["attributes"] = integer(raw[20:24])
            else:
                fields = dict(guid=guid(raw[4:20]), varstore_id=u16(raw, 2),
                              attributes=integer(raw[20:24]), size=u16(raw, 24),
                              name=bounded_text(raw[26:]), kind="efi_buffer")
            row = common(index, "VS", formset=parent, **fields)
            stores[parent, row["varstore_id"]].append(row)
        elif op in CONDITIONS or op == 0x18:
            row = common(index, "C", formset=parent, form=positions.get(active_form),
                         question=positions.get(active_q), kind=CONDITIONS.get(op, "Rule"),
                         body_end=rows[closing[index]][0] + 2, expression=expression(rows, closing, index))
            if op == 0x18:
                row["rule_id"] = raw[2]
            if op in (0x10, 0x11, 0x63):
                row["message_id"] = u16(raw, 2)
                label(row, row["message_id"], "message")
                if op == 0x63:
                    row["timeout"] = raw[4]
        elif op in (9, 0x5B) and active_q is not None:
            q = parsed[active_q]
            sid, kind, begin = (u16(raw, 2), raw[5], 6) if op == 9 else (u16(raw, 2), raw[4], 5)
            item = dict(offset=rows[index][0], length=len(raw), value_type=VALUE_TYPES[kind]
                        if kind < len(VALUE_TYPES) else kind,
                        conditions=[positions[n] for n in scopes if rows[n][1] in CONDITIONS])
            if op == 9:
                item.update(label_id=sid, flags=raw[4], value=typed_value(kind, raw[begin:]))
                label(item, sid, "label")
                q.setdefault("options", []).append(item)
                if q["kind"] == "OrderedList" and kind in VALUE_WIDTHS:
                    q.setdefault("element_widths", [])
                    if VALUE_WIDTHS[kind] not in q["element_widths"]:
                        q["element_widths"].append(VALUE_WIDTHS[kind])
            else:
                item["default_id"] = sid
                if scoped:
                    item["expression"] = expression(rows, closing, index)
                else:
                    item["value"] = typed_value(kind, raw[begin:])
                q.setdefault("defaults", []).append(item)
            if not scoped and kind == 7 and "value" in item:
                label(item, item["value"], "value_text")
            continue
        elif op in (0x5F, 0x60, 0x62, 0x0B, 0x1D, 0x27, 0x5A, 0x5C, 0x2D, 0x2E, 0x61):
            names = {0x5F: "GuidExtension", 0x60: "Security", 0x62: "RefreshId", 0x0B: "Locked",
                     0x1D: "Refresh", 0x27: "VarStoreDevice", 0x5A: "Value",
                     0x5C: "DefaultStore", 0x2D: "Read", 0x2E: "Write", 0x61: "Modal"}
            row = common(index, "IFR", formset=parent, form=positions.get(active_form),
                         question=positions.get(active_q), kind=names[op], opcode_sha256=sha(raw))
            if op in (0x5F, 0x60, 0x62):
                row["guid"] = guid(raw[2:18])
                if op == 0x5F and len(raw) > 18:
                    row["extension_selector"] = raw[18]
            if op == 0x1D:
                row["interval"] = raw[2]
            if op in (0x27, 0x5C):
                row["string_id"] = u16(raw, 2)
                label(row, row["string_id"], "text")
            if op == 0x5C:
                row["default_id"] = u16(raw, 4)
            if op in (0x2D, 0x2E, 0x5A) and scoped:
                row["expression"] = expression(rows, closing, index)
        else:
            continue
        parsed[index] = row

    for row in parsed.values():
        if not row["id"].startswith("Q:"):
            continue
        candidates = stores[row["formset"], row["varstore_id"]]
        if len(candidates) == 1 and row["varstore_id"]:
            store = candidates[0]
            row["varstore"] = store["id"]
            if store["kind"] in ("buffer", "efi_buffer"):
                key = "bit_offset" if "width_bits" in row else "byte_offset"
                row[key] = row["varstore_info"]
                width = row.get("width_bits" if key == "bit_offset" else "width_bytes")
                if width is not None and row[key] + width > store["size"] * (8 if key == "bit_offset" else 1):
                    row["outside_declared_store"] = True
            else:
                row["variable_name_id"] = row["varstore_info"]
                label(row, row["variable_name_id"], "variable_name")
        elif row["varstore_id"]:
            row["varstore_candidates"] = [s["id"] for s in candidates]

    wanted = {sid for _, sid, _ in labels}
    english = [(s, ids) for s, ids in string_records if s["language"] == "en-US"]
    # Full nonzero ID coverage is only compatibility, even when unique.
    compatible = [(s, ids) for s, ids in english if wanted <= ids.keys()]
    pinned = CODE_STRING_PACKAGES.get(pkg["offset"]) if pkg["stream"] == "decoded-main" else None
    if pinned is not None:
        matched = [(s, ids) for s, ids in english if s["offset"] == pinned]
        if len(matched) != 1:
            raise ValueError("code-linked string package missing")
        pkg["code_linked_english"] = matched[0][0]["id"]
    else:
        matched = compatible or english
    pkg["english_candidates"] = [{"package": s["id"], "matching_ids": len(wanted & ids.keys())}
                                 for s, ids in english]
    pkg["full_english_candidates"] = [s["id"] for s, _ in compatible]
    for row, sid, field in labels:
        if field in ("help", "message", "value_text"):
            # Keep locators/hashes for vendor prose and user-entered string types.
            row[field + "_sources"] = [[s["id"], ids[sid][0], ids[sid][1], ids[sid][2],
                                         sha(data[ids[sid][0]:ids[sid][0] + ids[sid][1]])]
                                        for s, ids in matched if sid in ids]
            continue
        hits = [(s["id"], string_value(data, ids[sid])) for s, ids in matched if sid in ids]
        if hits and all(t is not None and t == hits[0][1] for _, t in hits):
            row[field] = hits[0][1]
        elif hits:
            row[field + "_candidates"] = [[p, t] for p, t in hits if t is not None]
    pkg["formsets"] = [fs["id"] for fs in tables["formsets"][first_in_package:]]


def join_graph(tables):
    formsets = defaultdict(list)
    forms = defaultdict(list)
    questions = defaultdict(list)
    rules = defaultdict(list)
    for row in tables["formsets"]:
        formsets[row["guid"]].append(row["id"])
    for row in tables["forms"]:
        forms[row["formset"], row["form_id"]].append(row["id"])
    for row in tables["questions"]:
        questions[row["formset"], row["question_id"]].append(row["id"])
    for row in tables["conditions"]:
        if "rule_id" in row:
            rules[row["formset"], row["rule_id"]].append(row["id"])
    for row in tables["questions"]:
        if "reference" not in row:
            continue
        ref = row["reference"]
        target_guid = ref["formset_guid"]
        candidates = ([row["formset"]] if target_guid is None or target_guid == str(UUID(int=0))
                      else formsets[target_guid])
        ref["formset_candidates"] = candidates
        ref["form_candidates"] = [form for fs in candidates for form in forms[fs, ref["form_id"]]]
        ref["question_candidates"] = [q for fs in candidates for q in questions[fs, ref["question_id"]]
                                      if ref["question_id"]]
    for condition in tables["conditions"]:
        qids, rule_ids = set(), set()
        for _, op, value, *_ in condition["expression"]:
            if op in ("EqIdVal", "EqIdList", "EqIdId"):
                qids.add(value[0])
                if op == "EqIdId":
                    qids.add(value[1])
            elif op == "QuestionRef1":
                qids.add(value)
            elif op == "RuleRef":
                rule_ids.add(value)
        condition["question_inputs"] = {qid: questions[condition["formset"], qid] for qid in sorted(qids)}
        condition["rule_inputs"] = {rid: rules[condition["formset"], rid] for rid in sorted(rule_ids)}


def inventory_containers(streams, images, tables):
    """Follow known generated input arrays and PE HII resource package lists."""
    known = defaultdict(list)
    for pkg in tables["packages"]:
        if pkg.get("module") and "error" not in pkg:
            known[pkg["module"]].append(pkg)
    types = {1: "guid", 2: "forms", 4: "strings", 5: "fonts", 6: "images",
             7: "simple_fonts", 8: "device_path", 9: "keyboard_layout", 10: "animations", 0xdf: "end"}
    for image in images:
        key, stream = module_id(image), image["stream"]
        beginning = image["offset"]
        binary = streams[stream][beginning:beginning + image["length"]]
        package_offsets = {rec["pe_offset"]: rec for rec in known[key]}

        def chain(start, end):
            entries = []
            while start < end:
                if start + 4 > end:
                    return None
                size, kind = integer(binary[start:start + 3]), binary[start + 3]
                if not 4 <= size <= end - start or (kind not in types and not 0xe0 <= kind <= 0xff):
                    return None
                if kind == 0xdf and (size != 4 or start + size != end):
                    return None
                entries.append((start, size, kind))
                start += size
            return entries

        def add_container(start, end, entries, classification, **metadata):
            offset = beginning + start
            container = dict(id=record_id("HC", stream, offset), stream=stream, module=key,
                             offset=offset, length=end - start, sha256=sha(binary[start:end]),
                             kind=classification, packages=[], **metadata)
            for pos, size, kind in entries:
                if pos not in package_offsets:
                    at = beginning + pos
                    row = dict(id=record_id("HP", stream, at), stream=stream,
                               type=types.get(kind, "system_or_vendor"), type_byte=kind,
                               offset=at, length=size, sha256=sha(binary[pos:pos + size]),
                               **anchored(image, at, size))
                    tables["packages"].append(row)
                    package_offsets[pos] = row
                elif package_offsets[pos]["length"] != size:
                    raise ValueError("package framing conflict")
                container["packages"].append(package_offsets[pos]["id"])
            tables["hii-containers"].append(container)

        explicit = {rva_to_file(image, rva, 8) for rva in EXTRA_WRAPPERS.get(image["name"], [])}
        starts = explicit | {p - 4 for p in package_offsets if p >= 4}
        for start in sorted(starts):
            end = start + integer(binary[start:start + 4])
            entries = chain(start + 4, end) if start + 8 <= end <= len(binary) else None
            if entries and all(kind != 0xdf for _, _, kind in entries):
                add_container(start, end, entries, "generated_length_prefixed_array")
            elif start in explicit:
                raise ValueError(f"explicit HII container did not frame: {image['name']} RVA/file {start:#x}")
        if len(image["directories"]) <= 2 or not image["directories"][2][1]:
            continue
        base_rva, span = image["directories"][2]
        base = rva_to_file(image, base_rva, span)
        if base is None:
            raise ValueError("resource directory is not mapped")

        def resource_entries(relative):
            header = base + relative
            if relative + 16 > span:
                raise ValueError("truncated resource directory")
            count = u16(binary, header + 12) + u16(binary, header + 14)
            if relative + 16 + 8 * count > span:
                raise ValueError("invalid resource entry count")
            return [unpack_from("<II", binary, header + 16 + i * 8) for i in range(count)]

        for name, directory in resource_entries(0):
            if not name & 0x80000000:
                continue
            name_start = base + (name & 0x7fffffff)
            if binary[name_start:name_start + 8] != b"\x03\0H\0I\0I\0":
                continue
            for numeric_id, languages in resource_entries(directory & 0x7fffffff):
                for language, leaf in resource_entries(languages & 0x7fffffff):
                    if leaf + 16 > span:
                        raise ValueError("invalid HII resource leaf")
                    rva, size = unpack_from("<II", binary, base + leaf)
                    start = rva_to_file(image, rva, size)
                    if start is None or size < 24 or integer(binary[start + 16:start + 20]) != size:
                        raise ValueError("invalid HII resource list header")
                    end = start + size
                    entries = chain(start + 20, end)
                    if not entries or entries[-1][2] != 0xdf:
                        raise ValueError("invalid HII resource list terminator")
                    add_container(start, end, entries, "pe_hii_package_list",
                                  list_guid=guid(binary[start:start + 16]), language_id=language,
                                  resource_id=numeric_id, resource_directory_rva=base_rva)


def inventory(work, fd, out):
    streams = original_streams(work, fd)
    images = read(work / "inventory/pe.json")
    files = read(work / "inventory/ffs.json")
    deps = read(work / "inventory/depex.json")
    tables = {name: [] for name in ("modules", "ffs", "depex", "packages", "formsets", "forms",
                                   "questions", "varstores", "conditions", "ifr-extensions", "hii-containers")}
    tables["ffs"] = [dict(id=record_id("FFS", f["stream"], f["offset"]), **f) for f in files]
    for dep in deps:
        tables["depex"].append(dict(id=record_id("DX", dep["stream"], dep["offset"]), **dep))
    dep_links = defaultdict(list)
    for dep in tables["depex"]:
        dep_links[dep["stream"], dep["ffs_guid"]].append(dep["id"])
    summary = {"status": BINARY_STATUS, "streams": {}, "form_packages": {}, "string_packages": {}}
    for image in images:
        start, end = image["offset"], image["offset"] + image["length"]
        checked(streams[image["stream"]][start:end], image["sha256"])
        tables["modules"].append(dict(id=module_id(image), **image,
                                      depex=dep_links[image["stream"], image["ffs_guid"]]))
    for stream, data in streams.items():
        summary["streams"][stream] = {"size": len(data), "sha256": sha(data)}
        stream_images = [i for i in images if i["stream"] == stream]
        stream_files = [f for f in tables["ffs"] if f["stream"] == stream]

        def owners(offset, end):
            pe = next((p for p in stream_images if p["offset"] <= offset < end <= p["offset"] + p["length"]), None)
            ffs = next((f for f in stream_files if f["offset"] <= offset < end <= f["offset"] + f["length"]), None)
            return pe, ffs["id"] if ffs else None

        strings = defaultdict(list)
        for rec, ids in string_scan(data):
            offset = rec["offset"]
            pe, ffs_id = owners(offset, offset + rec["length"])
            row = dict(id=record_id("HS", stream, offset), stream=stream, ffs=ffs_id,
                       type="strings", **rec, **anchored(pe, offset, rec["length"]))
            tables["packages"].append(row)
            if ffs_id and "error" not in rec:
                strings[ffs_id].append((row, ids))
        summary["string_packages"][stream] = sum(map(len, strings.values()))
        found = list(forms_scan(data))
        summary["form_packages"][stream] = len(found)
        if stream == "decoded-main":
            old = {(p["offset"], p["length"], p["sha256"]) for p in read(work / "hii-candidates.json")["candidates"]}
            alternate = {(p["offset"], p["length"], p["sha256"]) for p in previous_forms_scan(data)}
            new = {(a, z - a, sha(data[a:z])) for a, z, _, _ in found}
            if old != alternate or old != new:
                raise ValueError(f"Stage 7 forms disagreement: old-only {old - new}, new-only {new - old}")
        for offset, end, rows, closing in found:
            pe, ffs_id = owners(offset, end)
            row = dict(id=record_id("HF", stream, offset), stream=stream, ffs=ffs_id,
                       type="forms", offset=offset, length=end - offset, sha256=sha(data[offset:end]),
                       opcode_count=len(rows), **anchored(pe, offset, end - offset))
            tables["packages"].append(row)
            make_ifr_tables(row, rows, closing, data, strings[ffs_id], tables)
    join_graph(tables)
    inventory_containers(streams, images, tables)
    summary["counts"] = {name: len(rows) for name, rows in tables.items()}
    summary["question_kinds"] = dict(sorted(Counter(q["kind"] for q in tables["questions"]).items()))
    summary["packages_by_type"] = dict(Counter(p["type"] for p in tables["packages"]))
    summary["text_resolution"] = "Contract-compatible same-FFS en-US candidates; never establishes registration."
    for name, rows in tables.items():
        write(out / f"{name}.json", rows)
    write(out / "inventory.json", summary)
    print(json.dumps({key: summary[key] for key in ("counts", "question_kinds", "form_packages", "string_packages")}, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("fd", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    args.output.mkdir(exist_ok=False)
    inventory(args.work, args.fd, args.output)


if __name__ == "__main__":
    main()
