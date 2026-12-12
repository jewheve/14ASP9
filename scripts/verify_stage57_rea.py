#!/usr/bin/env python3
"""Replay pinned REA source on local PSCN24WW streams. No installers or firmware execution."""
import argparse
import json
import lzma
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from setup_ifr_map import original_streams, read, sha
from verify_rea_apob import AMD, FD, MAIN, INVENTORY
from verify_setup_map import require

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "evidence/stage57-rea-sources.json"
INDEX = '5e4046905ed6cca659ded67f780b072a5e2ba426c3f0af39a53f6c5938c29c0f'


def stage_inputs(folder, checkout, work, fd):
    # Copy only reviewed files. No package scripts, dependency resolution or host hooks.
    for name, digest in read(MANIFEST)['files_sha256'].items():
        require(name.startswith('src/') and '..' not in Path(name).parts and name.endswith('.ts'),
                'unexpected source path')
        data = (checkout / name).read_bytes()
        require(sha(data) == digest, f'REA source mismatch in {name}')
        target = folder / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    (folder / 'package.json').write_text('{"type":"module"}')
    shutil.copyfile(ROOT / 'scripts/stage57_rea.mjs', folder / 'run.mjs')
    for name, digest in INVENTORY.items():
        data = (work / 'inventory' / (name+'.json')).read_bytes()
        require(sha(data) == digest, 'wrong inventory')
        (folder / (name+'.json')).write_bytes(data)
    index = work / 'amd-pei-index.json'
    require(sha(index.read_bytes()) == INDEX, 'wrong AMD carrier index')
    streams = original_streams(work, fd)
    for name, digest in [('FD', FD), ('decoded-main', MAIN), ('amd-pei', AMD)]:
        require(sha(streams[name]) == digest, f'wrong {name} stream')
    # Bind the existing stream cache to independently checked compressed bytes.
    packed = streams['FD'][20481056:20481056 + 8059638]
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=128 * 1024**2)
    decoded = decoder.decompress(packed, max_length=64 * 1024**2 + 1)
    require(decoded == streams['decoded-main'] and decoder.eof and not decoder.unused_data,
            'main framing')
    lookup = {sha(packed): 'decoded-main'}
    for row in read(index)['carriers']:
        p = row['data_offset']
        payload = streams[row['parent']][p:p + row['compressed_size']]
        require(lookup.setdefault(sha(payload), row['child']) == row['child'], 'ambiguous carrier')
    (folder / 'cache.json').write_text(json.dumps(lookup))
    for name, data in streams.items():
        require(Path(name).name == name, 'bad stream name')
        (folder / (name+'.bin')).write_bytes(data)


def run(folder, mode):
    command = ['node', '--permission', '--allow-fs-read=' + str(folder)]
    if mode == 'native':
        command.append('--experimental-transform-types')
    command += ['run.mjs', mode]
    result = subprocess.run(command, cwd=folder, env={'PATH': os.environ['PATH']},
                            check=True, stdout=subprocess.PIPE, timeout=120)
    return json.loads(result.stdout)


def check_legacy(folder, result):
    """Replay the existing adapter via real temporary ES modules."""
    shutil.copyfile(ROOT / 'scripts/rea-subset.cjs', folder / 'rea-subset.cjs')
    dest = folder / 'adapter'
    dest.mkdir(mode=0o700)
    files = read(folder / 'ffs.json')
    counts = {}
    for name in result['cursors']:
        target = dest / (name + '.json')
        subprocess.run(['node', '--permission', '--allow-fs-read=' + str(folder),
                        '--allow-fs-write=' + str(dest), 'rea-subset.cjs', 'src', name + '.bin',
                        target, '--node-transform'], cwd=folder, stdout=subprocess.DEVNULL,
                       env={'PATH': os.environ['PATH'], 'TMPDIR': str(dest)}, check=True, timeout=60)
        report = read(target)
        require(report['input']['sha256'] == sha((folder / (name + '.bin')).read_bytes()),
                'adapter stream mismatch')
        keys = ('offset', 'length', 'type', 'guid', 'sha256')
        observed = [r for v in report['volumes'] for r in v['files']]
        expected = [r for r in files if r['stream'] == name]
        require(sorted(tuple(r[k] for k in keys) for r in observed) ==
                sorted(tuple(r[k] for k in keys) for r in expected), 'adapter FFS mismatch')
        require(sum(len(r['sections']) for r in observed) == result['cursors'][name]['sections'],
                'adapter section mismatch')
        counts[name] = len(observed)
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('checkout', 'work', 'fd'):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        folder = Path(temp).resolve()
        stage_inputs(folder, args.checkout, args.work, args.fd)
        native = run(folder, 'native')
        transformed = run(folder, 'memory')
        require(native == transformed, 'REA loader disagreement')
        counts = check_legacy(folder, native)
    print(json.dumps({'status': 'OFFLINE_TESTED', 'scope': 'Selected REA source modules, no CLI or MCP.',
                      'source_manifest_sha256': sha(MANIFEST.read_bytes()),
                      'matching_loaders': ['native', 'memory'],
                      'legacy_adapter_ffs_matches': counts, **native}, indent=2))


if __name__ == '__main__':
    main()
