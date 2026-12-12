#!/usr/bin/env python3
"""Sequential LLVM checks using synthetic x86 instructions, no firmware needed."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from setup_code_xrefs import LengthChecker


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('library', type=Path)
    checker = LengthChecker(parser.parse_args().library.resolve(strict=True))
    # 0x48 is a prefix in long mode and a standalone DEC in 32-bit mode.
    data = bytes.fromhex('48 89 c1 90 c3')
    for machine, boundaries in ((0x8664, [0, 3, 4]), (0x14c, [0, 1, 3, 4])):
        rows = checker.decode_window(machine, data, 0x1000)
        if ([pc - 0x1000 for pc in rows] != boundaries
                or b''.join(raw for raw, _ in rows.values()) != data
                or not all(text for _, text in rows.values())):
            raise ValueError('unexpected LLVM boundaries or text')
    for args in ((0, data, 0), (0x14c, b'', 0), (0x8664, data, -1),
                 (0x8664, b'\x90\xe8\x00', 0), (0x14c, b'\x0f', 0)):
        try:
            checker.decode_window(*args)
        except ValueError:
            continue
        raise ValueError('accepted an invalid window')
    print('PASS: two mode checks and five invalid inputs')


if __name__ == '__main__':
    main()
