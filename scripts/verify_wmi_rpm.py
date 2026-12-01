#!/usr/bin/env python3
"""Verify original PSCN24WW WMAE fan-read behavior in an isolated ACPICA namespace."""

import argparse
import hashlib
import json
import re
import struct
import tempfile
import uuid
from pathlib import Path

from aml_fan_inventory import INVENTORY
from thermal_subset import Parser
from verify_pmf7 import ACPIEXEC, IASL, pinned, run

DSDT = "83232306a6e40c4c58d38dc968653b70c113afe9ff1457ca7c411bba034dc7fa"
GUIDS = {
    "other": "dc2a8805-3a8c-41ba-a6f7-092e0089cd3b",
    "gamezone": "887b54e3-dddc-4b2c-8b88-68a26a8835d0",
    "capdata00": "362a3afe-3d96-4665-8530-96dad5bb300e",
    "capdata01": "7a8f5407-cb67-4d6e-b547-39b3be018154",
    "fan_test": "b642801b-3d21-45de-90ae-6e86f164fb21",
}
WDG_NAME = 0xDCC1
WMAE_METHOD = 0xDE8B
FAN_GET = 17
MOCK = r'''
DefinitionBlock ("", "DSDT", 2, "LOCAL", "MOCKWMI", 1)
{
    Scope (\_SB)
    {
        Device (GZFD) { Name (_HID, "PNP0C14") }
        Device (PCI0)
        {
            Name (_HID, "MOCK0001")
            Device (LPC0)
            {
                Name (_ADR, Zero)
                Device (EC0)
                {
                    Name (_ADR, Zero)
                    Mutex (ECMT, 0)
                    Name (ATS4, 0x7A)
                    Name (ATS5, 0x7B)
                }
            }
        }
    }
}
'''


def get_wdg(dsdt):
    p = Parser(dsdt, WDG_NAME - 1)
    if p.take(6) != b"\x08_WDG\x11":
        raise ValueError("unexpected _WDG encoding")
    end = p.pkg()
    if p.take(2) != b"\x0a\x64" or end - p.p != 5 * 20:
        raise ValueError("unexpected _WDG size")
    blocks = {}
    for _ in range(5):
        key = str(uuid.UUID(bytes_le=p.take(16)))
        blocks[key] = {"object": p.take(2).decode("ascii"),
                       "instances": p.byte(), "flags": p.byte()}
    if blocks[GUIDS["other"]] != {"object": "AE", "instances": 1, "flags": 2}:
        raise ValueError("unexpected WMI method block")
    return blocks


def isolated_method_table(dsdt):
    p = Parser(dsdt, WMAE_METHOD)
    if p.byte() != 0x14:
        raise ValueError("unexpected AML method opcode")
    end = p.pkg()
    if p.take(5) != b"WMAE\x03" or not p.p < end <= len(dsdt):
        raise ValueError("unexpected method signature")
    method = dsdt[WMAE_METHOD:end]
    body = b"\x5c\x2e_SB_GZFD" + method
    length = 2 + len(body)
    if not 64 <= length < 4096:
        raise ValueError("unexpected scope length")
    scope = bytes((0x10, 0x40 | (length & 15), length >> 4)) + body
    table = bytearray(struct.pack("<4sIBB6s8sI4sI",
                                  b"SSDT", 36 + len(scope), 2, 0,
                                  b"LOCAL ", b"MOCKWMAE", 1, b"TEST", 1) + scope)
    table[9] = (-sum(table)) & 0xff
    return bytes(table), method


def compare_requests(acpiexec, fixture, derived):
    observations = []
    for channel in range(1, 5):
        feature = 0x04030000 | channel
        arguments = struct.pack("<II", feature, 0).hex(" ")
        command = (fr"execute \_SB.GZFD.WMAE 0 {FAN_GET} ({arguments}); "
                   r"evaluate \_SB.PCI0.LPC0.EC0.ATS4; evaluate \_SB.PCI0.LPC0.EC0.ATS5")
        log = run([acpiexec, "-di", "-dt", "-b", command, fixture, derived])
        no_result = re.findall(r"^No object was returned from evaluation of .*WMAE\s*$",
                               log, re.M)
        values = [int(value, 16) for value in re.findall(r"\[Integer\] = ([0-9A-F]+)", log)]
        if (len(no_result) != 1 or values != [0x7a, 0x7b]
                or re.search(r"ACPI (?:BIOS )?Error|failed with status", log)):
            raise ValueError(log)
        observations.append({"driver_channel": channel, "aml_returned_object": False,
                             "mock_values_preserved": True})
    return observations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("iasl", type=Path)
    parser.add_argument("acpiexec", type=Path)
    args = parser.parse_args()
    iasl, acpiexec = args.iasl.resolve(), args.acpiexec.resolve()
    pinned(iasl, IASL)
    pinned(acpiexec, ACPIEXEC)
    root = args.inventory / "local-only/aml"
    dsdt = pinned(root / f"{DSDT}.aml", DSDT)
    inventory = json.loads(pinned(args.inventory / "acpi.json", INVENTORY))
    hits = {name: [] for name in GUIDS}
    for row in inventory:
        blob = pinned(root / f"{row['sha256']}.aml", row["sha256"])
        for name, guid in GUIDS.items():
            needle = uuid.UUID(guid).bytes_le
            hits[name].extend({"table": row["oem_table_id"], "offset": match.start()}
                              for match in re.finditer(re.escape(needle), blob))
    blocks = get_wdg(dsdt)
    if any(hits[key] for key in ("capdata00", "capdata01", "fan_test")):
        raise ValueError("inspect candidate capability GUID before classifying")
    table, method = isolated_method_table(dsdt)
    with tempfile.TemporaryDirectory(prefix="wmi-rpm-") as directory:
        tmp = Path(directory)
        mock, derived = tmp / "mock.asl", tmp / "original-wmae.aml"
        mock.write_text(MOCK, encoding="ascii")
        run([iasl, "-p", mock.with_suffix(""), mock])
        derived.write_bytes(table)
        result = compare_requests(acpiexec, mock.with_suffix(".aml"), derived)
    print(json.dumps({
        "dsdt_sha256": DSDT,
        "acpi_tables_checked": len(inventory),
        "guid_occurrences": hits,
        "gzfd_driver_guid_blocks": {name: blocks[GUIDS[name]] for name in ("other", "gamezone")},
        "original_wmae_method_offset": WMAE_METHOD,
        "original_wmae_method_length": len(method),
        "original_wmae_method_sha256": hashlib.sha256(method).hexdigest(),
        "driver_read_observations": result,
        "scope": "original method evaluated with synthetic namespace and no hardware; firmware runtime table or driver activation unverified",
    }, indent=2))


if __name__ == "__main__":
    main()
