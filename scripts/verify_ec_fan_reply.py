#!/usr/bin/env python3
"""Interpret the original IT557x fan reply instructions against synthetic XDATA."""

import argparse
import ctypes
import json
import subprocess
import tempfile
from pathlib import Path

from extract_fd import FD_SHA
from inventory_ec import BANK_BYTES, digest, identify
from verify_pmf7 import pinned

PMC_STATUS = 0x1510
PMC_OUTPUT = 0x1511
HANDLER = 0xa44e
SELECTORS = (0x18, 0x19)
SPEED_WORDS = (0x8700, 0x8702)


def require_code(view, address, expected):
    expected = bytes.fromhex(expected)
    if view[address:address + len(expected)] != expected:
        raise ValueError(f"unexpected instruction bytes at CODE:{address:04x}")


def evidence(view):
    # Confirm the command table, its jump stub and the two indexed records.
    require_code(view, 0xa83f, "e5 3a 12 6f bd")
    require_code(view, 0xa860, "9c d5")
    require_code(view, 0xa89c, "02 a4 4e")
    require_code(view, 0xa8e3, "a9 2f d5")
    require_code(view, 0xa92f, "02 9d fc")
    require_code(view, 0x9dfc, "75 3b 01 22")
    require_code(view, 0xa954, "90 15 10 e0 30 e1 31 90 15 10 e0 30 e3 13")
    require_code(view, 0xa975, "90 15 14 e0 f5 3c")
    require_code(view, 0xa980, "60 07 af 3a 12 a8 3a 15 3b")
    require_code(view, 0x9549, "12 9c f7 60 0a e4 90 18 04 f0 90 18 05 f0 22 12 94 be")
    require_code(view, 0x94c8, "75 f0 15 a4 24 47 f5 82 e4 34 50 12 9b b3")
    require_code(view, 0x94d8, "75 f0 15 a4 24 4a f5 82 e4 34 50 12 9b b3")
    require_code(view, 0x9be1, "75 f0 15 a4 24 4d f5 82 e4 34 50 f5 83 02 6f 91")
    require_code(view, 0x9509, "7f da 7e e6 7d 20 12 73 69")
    require_code(view, 0x9521, "d3 94 10 e5 f0 94 27 40 10 74 27 75 f0 10")
    require_code(view, 0x9bb3, "f5 83 12 6f 91 02 6b 2a")
    require_code(view, 0x6f91, "e4 93 fb 74 01 93 fa 74 02 93 f9 22")
    require_code(view, 0x6b2a, "bb 01 06 89 82 8a 83 e0 22")
    channels = []
    for index, response in enumerate(SPEED_WORDS):
        table = 0x5047 + index * 0x15
        triples = [view[p:p + 3] for p in range(table, table + 9, 3)]
        if any(triple[0] != 1 for triple in triples):
            raise ValueError("unexpected non-XDATA pointer")
        high, low, stored = (int.from_bytes(t[1:], "big") for t in triples)
        if (high, low, stored) != (0x181f + 2 * index, 0x181e + 2 * index, response):
            raise ValueError("unexpected fan pointer table")
        channels.append({"selector": SELECTORS[index], "counter_high": high,
                         "counter_low": low, "speed_word": stored})
    return channels


def interpret_reply(code, selector, words):
    """Interpret only the selected handler, its wait loop and byte output helper."""
    xdata = {PMC_STATUS: 0}
    for address, word in zip(SPEED_WORDS, words):
        xdata[address], xdata[address + 1] = word >> 8, word & 0xff
    out = []
    stack = []
    bits = {}
    pc = HANDLER
    acc = dptr = r7 = 0
    for _ in range(128):
        instruction = code[pc]
        pc += 1
        if instruction == 0xe5 and code[pc] == 0x3c:
            acc = selector
            pc += 1
        elif instruction == 0x24:
            acc = (acc + code[pc]) & 0xff
            pc += 1
        elif instruction == 0x14:
            acc = (acc - 1) & 0xff
        elif instruction in (0x60, 0x70, 0x80):
            displacement = int.from_bytes(code[pc:pc + 1], "big", signed=True)
            pc += 1
            if instruction == 0x80 or (instruction == 0x60 and acc == 0) or (instruction == 0x70 and acc != 0):
                pc += displacement
        elif instruction in (0x90, 0x12):
            target = int.from_bytes(code[pc:pc + 2], "big")
            pc += 2
            if instruction == 0x90:
                dptr = target
            elif target in (0x9d73, 0x9d6d):
                stack.append(pc)
                pc = target
            else:
                raise ValueError("unexpected call from reply handler")
        elif instruction == 0xa3:
            dptr = (dptr + 1) & 0xffff
        elif instruction == 0xe0:
            acc = xdata[dptr]
        elif instruction == 0xff:
            r7 = acc
        elif instruction == 0xef:
            acc = r7
        elif instruction == 0xf0 and dptr == PMC_OUTPUT:
            out.append(acc)
        elif instruction in (0x20, 0x30):
            bit = code[pc]
            displacement = int.from_bytes(code[pc + 1:pc + 2], "big", signed=True)
            pc += 2
            set_bit = bool(acc & (1 << (bit - 0xe0))) if bit in (0xe0, 0xe1) else bits.get(bit, False)
            if set_bit == (instruction == 0x20):
                pc += displacement
        elif instruction in (0xc2, 0xd2):
            bits[code[pc]] = instruction == 0xd2
            pc += 1
        elif instruction == 0x75 and code[pc] in (0x8d, 0x8b):
            # Timer reload operands are consumed. The mock host drains each byte
            # immediately, so elapsed timer intervals are outside this model.
            pc += 2
        elif instruction == 0:
            continue
        elif instruction == 0x22:
            if not stack:
                return bytes(out)
            pc = stack.pop()
        else:
            raise ValueError(f"unsupported reply opcode {instruction:#x} at {pc - 1:#x}")
    raise ValueError("reply did not return within the instruction budget")


def check_model(view, scratch):
    source = Path(__file__).resolve().parent.parent / "recovered/ec_fan_reply.c"
    checked = {}
    for label, flags in (("O2", ["-O2"]), ("UBSan", ["-O0", "-fsanitize=undefined"])):
        library = scratch / f"{label}.so"
        subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
                        *flags, source, "-o", library], check=True, timeout=30)
        fn = ctypes.CDLL(str(library)).model_ec_fan_reply
        fn.argtypes = [ctypes.c_uint16, ctypes.POINTER(ctypes.c_uint8)]
        fn.restype = None
        result = (ctypes.c_uint8 * 2)()
        for i, selector in enumerate(SELECTORS):
            for value in range(65536):
                words = (value, value ^ 0xffff) if i == 0 else (value ^ 0xffff, value)
                fn(value, result)
                if bytes(result) != interpret_reply(view, selector, words):
                    raise ValueError(f"reply mismatch at selector {selector:#x}, word {value:#x}")
        checked[label] = len(SELECTORS) * 65536
    return checked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fd", type=Path)
    args = parser.parse_args()
    _, image = identify(pinned(args.fd, FD_SHA))
    view = image[:BANK_BYTES] + image[2 * BANK_BYTES:3 * BANK_BYTES]
    channels = evidence(view)
    with tempfile.TemporaryDirectory(prefix="ec-fan-reply-") as work:
        builds = check_model(view, Path(work))
    print(json.dumps({
        "bank1_view_sha256": digest(view),
        "channels": channels,
        "reply_byte_order": "low then high",
        "compiled_model_cases": builds,
        "scope": "original reply instructions with synthetic speed words and an always-ready PMC; no live transport, sampling, timing or full routine equivalence",
    }, indent=2))


if __name__ == "__main__":
    main()
