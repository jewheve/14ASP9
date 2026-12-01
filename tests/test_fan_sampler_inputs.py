#!/usr/bin/env python3
"""Test input schedule and strict TSV validation without Ghidra."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from fan_sampler_inputs import HEADER, expected_pairs, read_sampler_rows


def main():
    pairs = expected_pairs()
    with tempfile.TemporaryDirectory(prefix='fan-input-test-') as tmp:
        root = Path(tmp)
        java = root / 'RandomPairs.java'
        java.write_text('class RandomPairs { public static void main(String[] args) { '
                        'java.util.Random r = new java.util.Random(0x557L); '
                        'for (int i=0;i<128;i++) System.out.println(r.nextInt(65536)+","+r.nextInt(65536)); }}')
        observed = [tuple(map(int, line.split(','))) for line in subprocess.check_output(['java', str(java)], text=True, timeout=30).splitlines()]
        if observed != pairs[-128:]:
            raise ValueError('Java Random schedule mismatch')
        lines = ['\t'.join(HEADER)] + [f'{a}\t{b}\t0\t0' for a, b in pairs]
        path = root / 'samples.tsv'
        def write(rows):
            data = ('\n'.join(rows) + '\n').encode()
            path.write_bytes(data)
            return hashlib.sha256(data).hexdigest()
        digest = write(lines)
        if len(read_sampler_rows(path, digest)) != 612:
            raise ValueError('positive fixture failed')
        invalid = {'duplicate': lines[:2] + [lines[1]] + lines[3:],
                   'reordered': lines[:1] + [lines[2], lines[1]] + lines[3:],
                   'missing': lines[:-1], 'extra': lines + [lines[-1]],
                   'bad_header': ['bad'] + lines[1:],
                   'out_of_range': lines[:1] + ['0\t0\t65536\t0'] + lines[2:],
                   'bad_word': lines[:1] + ['0\t0\t-1\t0'] + lines[2:],
                   'extra_column': lines[:1] + [lines[1] + '\t0'] + lines[2:]}
        rejected = []
        for name, rows in invalid.items():
            write(rows)
            try:
                read_sampler_rows(path)
            except ValueError:
                rejected.append(name)
            else:
                raise ValueError('accepted negative case: ' + name)
        write(lines)
        try:
            read_sampler_rows(path, '0' * 64)
        except ValueError:
            rejected.append('wrong_digest')
        else:
            raise ValueError('accepted wrong digest')
    print(json.dumps({'unique_input_pairs': len(pairs), 'java_random_pairs_matched': len(observed),
                      'rejected': rejected, 'scope': 'synthetic TSV fixtures and Java Random; no Ghidra or EC execution'}, indent=2))


if __name__ == '__main__':
    main()
