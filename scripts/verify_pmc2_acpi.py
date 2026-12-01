#!/usr/bin/env python3
"""Test the board AML mailbox framing with synthetic two-byte EC replies."""

import argparse
import json
import re
import struct
import tempfile
from pathlib import Path

from extract_fd import FD_SHA
from inventory_ec import BANK_BYTES, digest, identify
from thermal_subset import Parser
from verify_pmf7 import ACPIEXEC, IASL, pinned, run
from verify_wmi_rpm import DSDT

ECMD = 0x5c7c
TABLE = 0x537d
SCOPE = r"\_SB.PCI0.LPC0.EC0"
MOCK = r'''
DefinitionBlock ("", "DSDT", 2, "LOCAL", "PMC2MOCK", 1)
{
    External (\_SB.PCI0.LPC0.EC0.ECMD, MethodObj)
    Scope (\_SB)
    {
        Device (PCI0)
        {
            Name (_HID, "MOCK0001")
            Device (LPC0)
            {
                Name (_ADR, Zero)
                Device (EC0)
                {
                    Name (_ADR, Zero)
                    Name (EC6C, Zero)
                    Name (EC68, Zero)
                    Name (FWLO, Zero)
                    Name (FWHI, Zero)
                    Name (NRED, Zero)
                    Method (WIBE, 1) { Return (Arg0 != 2) }
                    Method (WOBE, 1) { Return (Arg0 != 2) }
                    Method (WOBF, 1)
                    {
                        If (Arg0 != 2) { Return (One) }
                        If (NRED == Zero) { EC68 = FWLO }
                        ElseIf (NRED == One) { EC68 = FWHI }
                        Else { Return (One) }
                        NRED++
                        Return (Zero)
                    }
                    Method (TEST, 3, Serialized)
                    {
                        FWLO = Arg1
                        FWHI = Arg2
                        Return (ECMD (0xD5, Arg0))
                    }
                }
            }
        }
    }
}
'''


def ec_pmc2_init(image):
    bank = image[2 * BANK_BYTES:3 * BANK_BYTES]
    anchors = {
        0x4a4f: "7c 53 7d 7d e4 90 12 00 f0",
        0x4a58: "8d 82 8c 83 93 90 12 01 f0",
        0x4a6d: "90 12 00 74 01 f0",
        0x4a73: "8d 82 8c 83 e4 93 90 12 01 f0",
        0x4a89: "0f ef b4 1b c5",
    }
    for offset, expected in anchors.items():
        pattern = bytes.fromhex(expected)
        if bank[offset:offset + len(pattern)] != pattern:
            raise ValueError("unexpected EC2I table walker")
    ldn = None
    writes = {}
    for reg, value in struct.iter_unpack("BB", image[TABLE:TABLE + 27 * 2]):
        if reg == 7:
            ldn = value
        elif ldn == 0x12:
            writes[reg] = value
    if writes != {0x70: 0, 0x30: 1}:
        raise ValueError("unexpected PMC2 register writes")
    return writes


def isolate(dsdt):
    expected_region = bytes.fromhex("5b 80 43 4d 44 45 01 0a 62 0a 0b")
    offset = 0x5b5f
    if dsdt[offset:offset + len(expected_region)] != expected_region:
        raise ValueError("unexpected host I/O region")
    p = Parser(dsdt, offset + len(expected_region))
    if p.take(2) != b"\x5b\x81":
        raise ValueError("missing CMDE field package")
    end = p.pkg()
    if p.take(5) != b"CMDE\x11":
        raise ValueError("unexpected CMDE field flags")
    bit = 0
    fields = {}
    while p.p < end:
        if dsdt[p.p] == 0:
            p.byte()
            field = None
        else:
            field = p.take(4).decode("ascii")
        width_end = p.pkg()
        if field is not None:
            fields[field] = 0x62 + bit // 8
        # All widths in this pinned byte-access field fit one AML length byte.
        if width_end != p.p + 7:
            raise ValueError("unexpected field width")
        bit += 8
    if p.p != end or fields != {"EC62": 0x62, "EC66": 0x66, "EC68": 0x68, "EC6C": 0x6c}:
        raise ValueError("unexpected CMDE field map")
    p = Parser(dsdt, ECMD)
    if p.byte() != 0x14:
        raise ValueError("missing MethodOp")
    end = p.pkg()
    if p.take(5) != b"ECMD\x0a" or not p.p < end <= len(dsdt):
        raise ValueError("unexpected ECMD signature")
    method = dsdt[ECMD:end]
    body = b"\x5c\x2f\x04_SB_PCI0LPC0EC0_" + method
    length = 2 + len(body)
    scope = bytes((0x10, 0x40 | (length & 15), length >> 4)) + body
    table = bytearray(struct.pack("<4sIBB6s8sI4sI", b"SSDT", 36 + len(scope),
                                  2, 0, b"LOCAL ", b"PMC2TEST", 1, b"TEST", 1) + scope)
    table[9] = (-sum(table)) & 0xff
    return fields, method, bytes(table)


def compare(acpiexec, dsdt, method):
    rows = []
    for low, high in ((0, 0x12), (1, 0x34), (2, 0x56), (0xff, 0x78)):
        cmd = fr"execute {SCOPE}.TEST 0x18 0x{low:02x} 0x{high:02x}; evaluate {SCOPE}.NRED"
        out = run([acpiexec, "-di", "-dt", "-b", cmd, dsdt, method])
        if re.search(r"ACPI (?:BIOS )?Error|failed with status", out):
            raise ValueError(out)
        result, counter = out.split(fr"Evaluating {SCOPE}.NRED" + "\n")
        reads = re.search(r"\[Integer\] = ([0-9A-F]+)", counter)
        observed = int(reads[1], 16)
        if low <= 1:
            data = re.findall(r"^\s+[0-9A-F]{4}: ([0-9A-F ]+)\s+//", result, re.M)
            expected = (bytes((high,)) if low == 1 else b"").ljust(30, b"\x00")
            if bytes.fromhex(" ".join(data)) != expected or observed != low + 1:
                raise ValueError(out)
            value = "zero-filled buffer" if low == 0 else "only the second reply byte copied"
        else:
            if "[Integer] = 0000000000000001" not in result or observed != 2:
                raise ValueError(out)
            value = "integer error after mocked exhaustion"
        rows.append({"synthetic_reply": [low, high], "bytes_consumed": observed, "aml_result": value})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("fd", type=Path)
    parser.add_argument("iasl", type=Path)
    parser.add_argument("acpiexec", type=Path)
    args = parser.parse_args()
    iasl, acpiexec = args.iasl.resolve(), args.acpiexec.resolve()
    pinned(iasl, IASL)
    pinned(acpiexec, ACPIEXEC)
    _, image = identify(pinned(args.fd, FD_SHA))
    writes = ec_pmc2_init(image)
    dsdt = pinned(args.inventory / f"local-only/aml/{DSDT}.aml", DSDT)
    fields, method, table = isolate(dsdt)
    with tempfile.TemporaryDirectory(prefix="pmc2-acpi-") as work:
        out = Path(work)
        mock = out / "mock.asl"
        mock.write_text(MOCK, encoding="ascii")
        run([iasl, "-p", out / "mock", mock])
        original = out / "original-ecmd.aml"
        original.write_bytes(table)
        rows = compare(acpiexec, out / "mock.aml", original)
    print(json.dumps({
        "pmc2_ec_init_table_register_values": {f"{k:#x}": v for k, v in writes.items()},
        "dsdt_cmde_io_fields": {k: f"{v:#x}" for k, v in fields.items()},
        "original_ecmd_offset": ECMD,
        "original_ecmd_sha256": digest(method),
        "simulated_aml_results": rows,
        "scope": "original ECMD method with mocked I/O and wait methods; no firmware installation, host decode or live EC traffic checked",
    }, indent=2))


if __name__ == "__main__":
    main()
