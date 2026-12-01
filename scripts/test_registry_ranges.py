#!/usr/bin/env python3
"""Negative tests of current registry provenance checks, no file mutation."""
import argparse
import copy
import json
from pathlib import Path

from check_source_tree import ROOT, FD, EC, pinned, sha, registry_check


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory', type=Path)
    p.add_argument('fd', type=Path)
    args = p.parse_args()
    image = pinned(args.fd, FD)[0x268370:0x288370]
    if sha(image) != EC:
        raise ValueError('wrong EC image')
    registry = json.loads((ROOT / 'evidence/functions.json').read_text())
    registry_check(registry, args.inventory, image)
    legacy_case, = (index for index, record in enumerate(registry['records'])
                    if record['symbol'] == 'spd_read_request_model')
    mutators = {
        'wrong range digest': lambda j: j['records'][0]['range_sha256s'].__setitem__(0, '0' * 64),
        'missing range digest list': lambda j: j['records'][0].pop('range_sha256s'),
        'wrong range digest count': lambda j: j['records'][0]['range_sha256s'].append('0' * 64),
        'wrong legacy digest': lambda j: j['records'][legacy_case].__setitem__('range_sha256', '0' * 64),
        'shifted in-bounds range': lambda j: j['records'][0].__setitem__('ranges', [[673, 702]]),
        'whole helper without range': lambda j: (j['records'][0].__setitem__('ranges', []), j['records'][0].__setitem__('range_sha256s', [])),
        'wrong header digest': lambda j: j['header_files'].__setitem__('include/ec_compare.h', '0' * 40),
        'missing header': lambda j: j['header_files'].pop('include/ec_compare.h'),
    }
    rejected = {}
    for name, mutate in mutators.items():
        bad = copy.deepcopy(registry)
        mutate(bad)
        try:
            registry_check(bad, args.inventory, image)
        except ValueError as exc:
            rejected[name] = str(exc)
        else:
            raise RuntimeError(f'negative case accepted: {name}')
    print(json.dumps(dict(rejected=rejected, total=len(rejected), scope='metadata mutation tests; no firmware execution or modified on-disk files'), indent=2))


if __name__ == '__main__':
    main()
