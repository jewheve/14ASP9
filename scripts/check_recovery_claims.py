#!/usr/bin/env python3
"""Fail closed on unreviewed recovery claims; not a semantic proof checker."""
import argparse
import collections
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWED = {'whole_helper': {'TESTED_EQUIVALENT', 'RECONSTRUCTED_UNVERIFIED'},
           'partial_model': {'PARTIALLY_RECOVERED'}}


def blob(data):
    return hashlib.sha1(f'blob {len(data)}\0'.encode() + data).hexdigest()


def read_inside(root, name):
    relative = Path(name)
    if relative.is_absolute() or '..' in relative.parts:
        raise ValueError('invalid evidence path')
    path = (root / relative).resolve()
    if not path.is_relative_to(root.resolve()) or not path.is_file():
        raise ValueError('missing or external evidence: ' + name)
    return path.read_bytes()


def validate(root):
    raw = read_inside(root, 'evidence/functions.json')
    registry = json.loads(raw)
    review = json.loads(read_inside(root, 'evidence/recovery-claims.json'))
    if registry.get('schema_version') != 2 or review.get('schema_version') != 1:
        raise ValueError('unsupported registry or review schema')
    if blob(raw) != review['reviewed_registry_git_blob']:
        raise ValueError('registry changed without an explicit claim review')
    references, symbols, counts = set(), set(), collections.Counter()
    for record in registry['records']:
        symbol, kind, status = (record[k] for k in ('symbol', 'kind', 'status'))
        if symbol in symbols or not symbol:
            raise ValueError('duplicate or empty symbol')
        symbols.add(symbol)
        if status not in ALLOWED.get(kind, set()):
            raise ValueError('unsupported kind/status: ' + symbol)
        if not isinstance(record.get('scope'), str) or not record['scope'].strip():
            raise ValueError('missing verification scope: ' + symbol)
        if kind == 'whole_helper' and not record.get('ranges'):
            raise ValueError('whole helper has no original range: ' + symbol)
        references.add(record['evidence'])
        verification = record.get('verification', {})
        if 'cases_per_build' in verification:
            count = verification['cases_per_build']
            if type(count) is not int or count <= 0 or 'report' not in verification:
                raise ValueError('invalid case count or missing report: ' + symbol)
        for key in ('report', 'projected_symbolic_model_proof'):
            if key in verification:
                references.add(verification[key])
        counts[status] += 1
    if dict(counts) != review['reviewed_status_counts']:
        raise ValueError('claim counts differ')
    if references != set(review['evidence_git_blobs']):
        raise ValueError('evidence set differs from review')
    for path, digest in review['evidence_git_blobs'].items():
        if blob(read_inside(root, path)) != digest:
            raise ValueError('reviewed evidence blob differs: ' + path)
    return {'registered_claims': len(symbols), 'status_counts': dict(counts),
            'reviewed_evidence_files': len(references),
            'scope': 'metadata drift gate, not independent proof or rerun of historical tests'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, default=ROOT)
    a = p.parse_args()
    print(json.dumps(validate(a.root), indent=2))


if __name__ == '__main__':
    main()
