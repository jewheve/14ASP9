#!/usr/bin/env python3
"""Validate the exact Ghidra stage19 input schedule and unsigned word fields."""
import csv
import hashlib
import io

HEADER = ['counter_a', 'counter_b', 'word_a', 'word_b']
EDGES = (0, 1, 2, 16, 31, 32, 33, 34, 127, 128, 214, 215, 216, 217, 255,
         256, 257, 1024, 32767, 32768, 65534, 65535)


def expected_pairs():
    pairs = [(a, b) for a in EDGES for b in EDGES]
    # java.util.Random, nextInt(65536) is the top 16 bits of each new state.
    multiplier, mask = 0x5deece66d, (1 << 48) - 1
    state = (0x557 ^ multiplier) & mask
    for _ in range(128):
        state = (state * multiplier + 11) & mask
        a = state >> 32
        state = (state * multiplier + 11) & mask
        pairs.append((a, state >> 32))
    if len(pairs) != 612 or len(set(pairs)) != len(pairs):
        raise ValueError('unexpected generated input schedule')
    return pairs


def read_sampler_rows(path, expected_sha256=None):
    data = path.read_bytes()
    if expected_sha256 is not None and hashlib.sha256(data).hexdigest() != expected_sha256:
        raise ValueError('Ghidra TSV SHA-256 mismatch')
    rows = csv.reader(io.StringIO(data.decode('ascii'), newline=''), delimiter='\t')
    if next(rows, None) != HEADER:
        raise ValueError('unexpected Ghidra TSV header')
    result = []
    for row in rows:
        if len(row) != 4 or any(not field.isdecimal() for field in row):
            raise ValueError('invalid Ghidra TSV row')
        words = tuple(map(int, row))
        if any(not 0 <= word <= 65535 for word in words):
            raise ValueError('Ghidra TSV word out of range')
        result.append(words)
    if [row[:2] for row in result] != expected_pairs():
        raise ValueError('Ghidra TSV input schedule differs')
    return result
