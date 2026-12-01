#!/usr/bin/env python3
"""Compare the fan speed model against two offline 8051 emulators."""

import argparse
import csv
import ctypes
import json
import subprocess
import tempfile
from pathlib import Path

from verify_pmf7 import pinned

VIEW = "4164920af112983bc12e608518830fd0b18b1611171c693a921debf5593c385d"
UPSTREAM = {
    "emu8051.h": "3cf6f070b8cd51791aeb2555dcfdcb75220b3931f1617c7e2a6148c0628a7a63",
    "opcodes.c": "76e33619b88d60042f5275f62af6599a2b5495186d43ad18be477543b2f34263",
    "core.c": "8f11018c38f6bdd5754cb9cb420d9ed3f07c3c4c71e18c68a37965e544c432d6",
    "disasm.c": "0ea5dddc11310d8f1fcff475ff3e3f177ce8b0163b71444c2b937ad55021601e",
}
ROOT = Path(__file__).resolve().parents[1]


def build(path, flags, *sources):
    subprocess.run(["cc", "-std=c11", "-O2", "-fPIC", "-shared", *flags,
                    *sources, "-o", path], check=True, timeout=30)
    return ctypes.CDLL(str(path))


def check(view, sources, ghidra_rows):
    result = (ctypes.c_uint16 * 2)()
    ghidra_mismatches = 0
    examples = {}
    with tempfile.TemporaryDirectory(prefix="ec-speed-") as work:
        output = Path(work)
        sim = build(output / "sim.so", ["-I", str(sources)],
                    ROOT / "verification/ec_fan_sampler_harness.c",
                    *(sources / name for name in UPSTREAM if name.endswith(".c")))
        sample = sim.sample_ec_fans
        sample.argtypes = [ctypes.c_char_p, ctypes.c_uint16, ctypes.c_uint16,
                           ctypes.POINTER(ctypes.c_uint16)]
        sample.restype = ctypes.c_int
        models = []
        for label, flags in (("O2", []), ("UBSan", ["-O0", "-fsanitize=undefined"])):
            library = build(output / f"{label}.so", flags, ROOT / "recovered/ec_fan_speed.c")
            model = library.model_ec_fan_speed
            model.argtypes = [ctypes.c_uint16]
            model.restype = ctypes.c_uint16
            models.append(model)

        def observed(a, b):
            status = sample(view, a, b, result)
            if status:
                raise ValueError(f"emulation failed for {(a, b)} with status {status}")
            return tuple(result)

        for a in range(65536):
            b = a ^ 0xffff
            reference = observed(a, b)
            for model in models:
                if (model(a), model(b)) != reference:
                    raise ValueError(f"model mismatch for {(a, b)}: {reference}")
            if a in (0, 16, 32, 214, 215, 216, 217, 65535):
                examples[str(a)] = reference[0]

        with ghidra_rows.open(newline="") as rows:
            ghidra_count = 0
            for row in csv.DictReader(rows, delimiter="\t"):
                a, b, w1, w2 = (int(row[k]) for k in ("counter_a", "counter_b", "word_a", "word_b"))
                ghidra_count += 1
                ghidra_mismatches += sum(x != y for x, y in zip((w1, w2), observed(a, b)))
        if ghidra_count != 612:
            raise ValueError("unexpected Ghidra sample count")
    return {
        "code_view_sha256": VIEW,
        "original_sampler_inputs_per_channel": 65536,
        "model_word_checks_per_build": 131072,
        "model_builds_passed": 2,
        "ghidra_input_pairs": ghidra_count,
        "ghidra_word_disagreements": ghidra_mismatches,
        "sample_outputs": examples,
        "scope": "cached words with stable synthetic counters and a fixed code bank; no timer, interrupt, hardware I/O or pulse calibration",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("view", type=Path)
    parser.add_argument("emulator_sources", type=Path)
    parser.add_argument("ghidra_tsv", type=Path)
    args = parser.parse_args()
    view = pinned(args.view, VIEW)
    for filename, sha in UPSTREAM.items():
        pinned(args.emulator_sources / filename, sha)
    print(json.dumps(check(view, args.emulator_sources, args.ghidra_tsv), indent=2))


if __name__ == "__main__":
    main()
