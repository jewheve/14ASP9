#!/usr/bin/env python3
"""Synthetic negative cases for the recovery claim metadata gate."""
import copy
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from check_recovery_claims import blob, validate


def main():
    baseline = {'schema_version': 2, 'records': [
        {'symbol': 'helper', 'kind': 'whole_helper', 'status': 'TESTED_EQUIVALENT',
         'scope': 'finite ordinary RAM tests', 'ranges': [[1, 2]], 'evidence': 'docs/test.md'},
        {'symbol': 'model', 'kind': 'partial_model', 'status': 'PARTIALLY_RECOVERED',
         'scope': 'output-only', 'ranges': [], 'evidence': 'docs/test.md'}]}
    evidence = b'Synthetic evidence for metadata tests.\n'
    with tempfile.TemporaryDirectory(prefix='claims-negative-') as tmp:
        root = Path(tmp)
        (root / 'evidence').mkdir()
        (root / 'docs').mkdir()
        doc = root / 'docs/test.md'
        reg = root / 'evidence/functions.json'
        manifest = root / 'evidence/recovery-claims.json'

        def write(value, *, repin=True):
            raw = json.dumps(value).encode()
            reg.write_bytes(raw)
            review = {'schema_version': 1, 'reviewed_registry_git_blob': blob(raw if repin else json.dumps(baseline).encode()),
                      'reviewed_status_counts': {'TESTED_EQUIVALENT': 1, 'PARTIALLY_RECOVERED': 1},
                      'evidence_git_blobs': {'docs/test.md': blob(evidence)}}
            manifest.write_text(json.dumps(review))
            doc.write_bytes(evidence)

        write(baseline)
        valid = validate(root)
        if valid['registered_claims'] != 2:
            raise ValueError('positive fixture failed')
        rejected = []
        mutations = {
            'unreviewed_scope_change': (lambda j: j['records'][0].update(scope='changed'), False),
            'partial_promoted': (lambda j: j['records'][1].update(status='TESTED_EQUIVALENT'), True),
            'unsupported_proof': (lambda j: j['records'][0].update(status='PROVEN_EQUIVALENT'), True),
            'missing_scope': (lambda j: j['records'][0].update(scope=''), True),
            'missing_range': (lambda j: j['records'][0].update(ranges=[]), True),
            'duplicate_symbol': (lambda j: j['records'][1].update(symbol='helper'), True),
            'bad_case_count': (lambda j: j['records'][0].update(verification={'cases_per_build': 0}), True),
            'unreviewed_evidence': (lambda j: j['records'][0].update(evidence='docs/other.md'), True),
        }
        for name, (mutate, repin) in mutations.items():
            value = copy.deepcopy(baseline)
            mutate(value)
            write(value, repin=repin)
            try:
                validate(root)
            except ValueError:
                rejected.append(name)
            else:
                raise ValueError('accepted negative case: ' + name)
        for name in ('changed_evidence', 'missing_evidence'):
            write(baseline)
            if name == 'changed_evidence':
                doc.write_bytes(b'changed')
            else:
                doc.unlink()
            try:
                validate(root)
            except ValueError:
                rejected.append(name)
            else:
                raise ValueError('accepted negative case: ' + name)
    print(json.dumps({'positive_fixture_passed': True, 'rejected': rejected,
                      'scope': 'synthetic metadata tests; no semantic proof'}, indent=2))


if __name__ == '__main__':
    main()
