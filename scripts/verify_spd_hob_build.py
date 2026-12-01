#!/usr/bin/env python3
"""Run the existing stage9 SPD HOB payload check in two strict host builds."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('producer_pe', type=Path)
    a = p.parse_args()
    results = {}
    with tempfile.TemporaryDirectory(prefix='spd-hob-') as tmp:
        for label, flags in (('O2', ['-O2']), ('UBSan', ['-O0', '-fsanitize=undefined', '-fno-sanitize-recover=all'])):
            lib = Path(tmp) / (label + '.so')
            subprocess.run(['cc', '-std=c11', '-Wall', '-Wextra', '-Werror', '-shared', '-fPIC', *flags,
                            str(ROOT / 'recovered/spd_hob_payload.c'), '-o', str(lib)], check=True, timeout=30)
            run = subprocess.run([sys.executable, str(ROOT / 'scripts/test_spd_hob_payload.py'),
                                  str(a.producer_pe.resolve()), str(lib)], check=True, capture_output=True, timeout=60)
            if run.stderr:
                raise ValueError('unexpected stderr from SPD payload check')
            report = json.loads(run.stdout)
            if report['cases'] != 252:
                raise ValueError('unexpected case count')
            results[label] = {'cases': report['cases'], 'stdout_sha256': hashlib.sha256(run.stdout).hexdigest()}
    if results['O2'] != results['UBSan']:
        raise ValueError('historical model build reports differ')
    print(json.dumps({'builds': results, 'comparisons_total': sum(r['cases'] for r in results.values()),
                      'scope': 'repeated stage9 scoped payload check; no original execution or new recovery credit'}, indent=2))


if __name__ == '__main__':
    main()
