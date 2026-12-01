#!/usr/bin/env python3
"""Disassemble the PSCN24WW AML inventory and report selected fan interface names."""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path

from verify_pmf7 import IASL, pinned

INVENTORY = "1bcf5bd78685de37ef92b1c53875799eed3594e17941f5ef1d8ca2c5eb3b58f6"
FAN_NAMES = "FANS FA1S FA2S FAN0 FAN1 FAN2 _FST _FIF _FPS _FSL".split()
OTHER_NAMES = "APX7 OPM7 FNSP FULB FUHB MHIF DYTC VPCR VPCW _WDG ECFanRPM".split()
PEERS = {"CPMCMN", "CPMPMF", "OEMPMF", "THERMAL0"}
NON_CODE = re.compile(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"', re.S)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def execute(iasl, log, *args):
    result = subprocess.run([iasl, *args], check=False, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=40)
    log.write_bytes(result.stdout)
    return result.returncode


def asl_code(path):
    return NON_CODE.sub(" ", path.read_text(encoding="ascii"))


def raw_hits(data, target):
    return [match.start() for match in re.finditer(re.escape(target), data)]


def inspect_table(row, source, iasl, output):
    table_id = row["oem_table_id"]
    data = pinned(source, row["sha256"])
    if len(data) != row["length"] or sum(data) & 0xff:
        raise ValueError(f"invalid table {source.name}")
    prefix = output / source.stem
    dsl = prefix.with_suffix(".dsl")
    if execute(iasl, prefix.with_suffix(".disassemble.log"), "-d", "-p", prefix, source) or not dsl.is_file():
        raise ValueError(f"iASL failed to disassemble {source.name}")
    code = asl_code(dsl)
    raw = {name: offsets for name in FAN_NAMES + OTHER_NAMES
           if (offsets := raw_hits(data, name.encode("ascii")))}
    for name, eisa_id in (("PNP0C09", b"\x41\xd0\x0c\x09"),
                          ("PNP0C0B", b"\x41\xd0\x0c\x0b"),
                          ("PNP0C14", b"\x41\xd0\x0c\x14")):
        if offsets := sorted(raw_hits(data, eisa_id) + raw_hits(data, name.encode("ascii"))):
            raw[name] = offsets
    for name in ("VPC2004",):
        if offsets := raw_hits(data, name.encode("ascii")):
            raw[name] = offsets
    emitted = sorted(name for name in FAN_NAMES + OTHER_NAMES
                     if re.search(fr"\b{re.escape(name)}\b", code))
    emitted_ids = sorted(set(re.findall(
        r'\b(?:PNP0C09|PNP0C0B|PNP0C14|VPC2004)\b', dsl.read_text(encoding="ascii"))))
    rebuilt = output / f"{source.stem}-rebuilt"
    compile_log = rebuilt.with_suffix(".log")
    status = execute(iasl, compile_log, "-p", rebuilt, dsl)
    report = {"id": table_id, "sha256": row["sha256"], "offset": row["offset"],
              "length": len(data), "recompiled": status == 0}
    if status:
        report["compiler_errors"] = len(re.findall(rb"^Error\s+\d+", compile_log.read_bytes(), re.M))
    else:
        candidate = rebuilt.with_suffix(".aml").read_bytes()
        report["identical_aml_body"] = candidate[36:] == data[36:]
    if raw or emitted or emitted_ids:
        report.update(raw_hits=raw, asl_tokens=emitted, asl_id_mentions=emitted_ids)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("iasl", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    iasl = args.iasl.resolve()
    pinned(iasl, IASL)
    inventory = json.loads(pinned(args.inventory / "acpi.json", INVENTORY))
    extracted = args.inventory / "local-only/aml"
    output = args.output.resolve()
    output.mkdir()
    records = []
    peers = {}
    for row in inventory:
        source = extracted / f"{row['sha256']}.aml"
        records.append(inspect_table(row, source, iasl, output))
        if row["oem_table_id"] in PEERS or row["signature"] == "DSDT":
            peers[row["oem_table_id"]] = source
    context = {}
    for name, source in peers.items():
        prefix = output / name.replace(" ", "-")
        external = [peer for peer in peers.values() if peer != source]
        if execute(iasl, prefix.with_suffix(".log"), "-e", *external, "-d", "-p", prefix, source):
            raise ValueError(f"context disassembly failed: {name}")
        code = asl_code(prefix.with_suffix(".dsl"))
        context[name] = {
            "inputs": [path.stem for path in external],
            "opm7_external_declared": bool(re.search(r"External\s*\([^,]*\bOPM7\b", code)),
            "opm7_or_apx7_definitions": re.findall(r"Method\s*\(\s*(OPM7|APX7)\b", code),
        }
    result = {
        "inventory_sha256": INVENTORY,
        "iasl_sha256": IASL,
        "disassembled": len(records),
        "recompiled": sum(row["recompiled"] for row in records),
        "identical_aml_bodies": sum(row.get("identical_aml_body", False) for row in records),
        "standard_or_yogafan_name_hits": sum(bool(set(FAN_NAMES + ["PNP0C0B"]) &
            (set(row.get("raw_hits", ())) | set(row.get("asl_tokens", ())) |
             set(row.get("asl_id_mentions", ())))) for row in records),
        "context_disassembly": context,
        "selected_evidence": [row for row in records if "raw_hits" in row or not row["recompiled"]],
        "scope": "static AML candidates; binary and ASL name searches, no runtime namespace or telemetry result",
    }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
