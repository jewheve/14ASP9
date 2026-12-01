#!/usr/bin/env python3
"""Compare the PMF function 7 model with original AML in the ACPICA simulator."""

import argparse
import ctypes
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path

CPM = "91fa43973a3136d57db8c15cdb305973f8728a32cd47cf4d1bc4482d850ba37d"
OEM = "ed73e76cc9576888a69a1675ccdf1579a435203c32693256ba9f83f84aae2e20"
PEIM = "64341e37a999966bdb8fe00f0d69cfc705980381fb20d3f4e2e4d0b437370b3f"
DXE = "5ce606844f97b75d0808b84a0832c5ae02e6398a1c043c8b9d82b636267abc3e"
IASL = "f2239c601513fae20b5db321ca046a354e25de43292b44d207a25c43cf826e26"
ACPIEXEC = "ed34c85d909778c833abed6be817dc3f46cf917b2e11a18bb6f6ec7e04776ad3"
MOCK = r'''
DefinitionBlock ("", "DSDT", 2, "LOCAL", "MOCKPMF", 1)
{
    External (\_SB.PMTP, FieldUnitObj)
    External (\_SB.PMF.M480, BuffObj)
    Method (M460, 7, Serialized) {}
    Method (TIO0, 0, Serialized) { Return (\_SB.PMTP) }
    Method (TPRE, 1, Serialized)
    {
        \_SB.PMF.M480 [0] = Arg0
        \_SB.PMF.M480 [0x0A] = Arg0
        \_SB.PMF.M480 [0xFE] = Arg0
    }
}
'''


def pinned(path, expected):
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"unexpected SHA-256 for {path.name}")
    return data


def renamed_cpm(data, inputs):
    pe = inputs / "pe"
    dxe = pinned(pe / f"{DXE}.efi", DXE)
    peim = pinned(pe / f"{PEIM}.efi", PEIM)
    if (dxe[0x3C3:0x3CB] != bytes.fromhex("81 3a 4f 50 4d 37 74 32")
            or dxe[0x3FD:0x403] != bytes.fromhex("41 8b 40 18 eb 0a")
            or dxe[0x649:0x64F] != bytes.fromhex("8b 83 9f 01 00 00")
            or dxe[0x40D:0x417] != bytes.fromhex("85 c0 0f 84 23 01 00 00 89 02")
            or peim[0x300:0x304] != b"$AE0"):
        raise ValueError("PMF name rewrite evidence mismatch")
    replacement = peim[0x49F:0x4A3]
    if replacement != b"APX7":
        raise ValueError("unexpected APX7 configuration")
    offsets = [m.start() for m in re.finditer(b"OPM7", data)]
    if offsets != [0x474, 0xDE3, 0xDFD, 0xE0F]:
        raise ValueError("unexpected OPM7 locations")
    table = bytearray(data)
    for offset in offsets:
        table[offset:offset + 4] = replacement
    table[9] = 0
    table[9] = (-sum(table)) & 0xff
    return table, offsets


def run(command):
    proc = subprocess.run(command, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, timeout=60)
    if proc.returncode:
        raise RuntimeError(f"{Path(command[0]).name} exited {proc.returncode}:\n{proc.stdout}")
    return proc.stdout


def evaluate(acpiexec, mock, cpm, oem, case):
    mode, index, sentinel = case
    request = bytes((7, 0, mode)) + index.to_bytes(4, "little")
    command = (fr"execute \TPRE 0x{sentinel:02x}; execute \_SB.PMF.APMF 7 "
               fr"({request.hex(' ')}); execute \TIO0")
    result = run([acpiexec, "-di", "-dt", "-vr", "-b", command, mock, cpm, oem])
    if re.search(r"ACPI (?:BIOS )?Error|failed with status", result):
        raise ValueError(result)
    buffers, ports = result.split("Evaluating \\TIO0\n")
    if "[Buffer] Length FF" not in buffers or "AcpiExec: Region access on SpaceId 01" not in ports:
        raise ValueError(result)
    rows = re.findall(r"^\s+[0-9A-F]{4}: ([0-9A-F ]+)\s+//", buffers, re.M)
    port = re.search(r"\[Integer\] = ([0-9A-F]+)", ports)
    if not port:
        raise ValueError(result)
    return bytes.fromhex(" ".join(rows)), int(port[1], 16)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("iasl", type=Path)
    parser.add_argument("acpiexec", type=Path)
    args = parser.parse_args()
    iasl, acpiexec = args.iasl.resolve(), args.acpiexec.resolve()
    pinned(iasl, IASL)
    pinned(acpiexec, ACPIEXEC)
    inputs = args.inventory.resolve() / "local-only"
    cpm = inputs / "aml" / f"{CPM}.aml"
    oem = inputs / "aml" / f"{OEM}.aml"
    original = pinned(cpm, CPM)
    pinned(oem, OEM)
    selected_rename, offsets = renamed_cpm(original, inputs)
    cases = [(mode, index, 0x5a + n) for n, (mode, index) in enumerate(
        (mode, index) for mode in (0, 1, 255)
        for index in (0, 1, 0x100, 0x12345678, 0x1000000, 0xffffffff))]
    model_source = Path(__file__).resolve().parent.parent / "recovered/pmf7_model.c"
    with tempfile.TemporaryDirectory(prefix="verify-pmf7-") as temp:
        output = Path(temp)
        mock = output / "mock.asl"
        mock.write_text(MOCK, encoding="ascii")
        run([iasl, "-p", output / "mock", mock])
        overlay = output / "cpm-hook-model.aml"
        overlay.write_bytes(selected_rename)
        models = []
        array = ctypes.c_uint8 * 255
        for number, flags in enumerate((["-O2"], ["-O0", "-fsanitize=undefined"])):
            library = output / f"model-{number}.so"
            run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                 *flags, str(model_source), "-o", str(library)])
            model = ctypes.CDLL(str(library)).model_pmf7
            model.argtypes = [ctypes.c_bool, ctypes.c_uint8, ctypes.c_uint32,
                              ctypes.POINTER(ctypes.c_uint8), ctypes.POINTER(ctypes.c_uint32)]
            model.restype = None
            models.append(model)
        observations = {}
        for resolved, table in ((False, cpm), (True, overlay)):
            for case in cases:
                observations[resolved, case] = evaluate(acpiexec, mock.with_suffix(".aml"), table, oem, case)
        for model in models:
            for (resolved, (mode, index, sentinel)), expected in observations.items():
                buffer = array()
                for slot in (0, 10, 254):
                    buffer[slot] = sentinel
                trace = ctypes.c_uint32()
                model(resolved, mode, index, buffer, ctypes.byref(trace))
                if (bytes(buffer), trace.value) != expected:
                    raise ValueError(f"model mismatch: {resolved=}, {mode=}, {index=}")
    report = {
        "cpm_sha256": CPM,
        "oem_sha256": OEM,
        "selected_rename_sha256": hashlib.sha256(selected_rename).hexdigest(),
        "opm7_offsets": offsets,
        "interpreter_evaluations": len(observations),
        "builds": 2,
        "model_comparisons": len(observations) * 2,
        "response_bytes_checked_per_evaluation": 255,
        "resolved_response_header": next(value[0][:10].hex()
                                         for key, value in observations.items() if key[0]),
        "scope": "original AML methods with optional offline NameSeg rewrite, simulated SystemIO, mock debug method; runtime installation, timing and hardware unverified",
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
