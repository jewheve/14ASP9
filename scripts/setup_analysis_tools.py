#!/usr/bin/env python3
"""Restore the reviewed rootless Linux x86-64 analysis tools, not firmware."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def verified(path, record):
    return (path.is_file() and path.stat().st_size == record['size'] and
            hashlib.file_digest(path.open('rb'), 'sha256').hexdigest() == record['sha256'])


def archive(cache, record, relative):
    path = cache / relative
    if path.exists():
        if not verified(path, record):
            raise ValueError(f'archive mismatch: {record["name"]}')
        return path
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        staged = Path(tmp) / 'download'
        subprocess.run(['curl', '--fail', '--location', '--silent', '--show-error',
                        '--connect-timeout', '15', '--max-time', '600',
                        '--max-filesize', str(record['size']), '--output', str(staged),
                        record['url']], check=True)
        if not verified(staged, record):
            raise ValueError(f'download mismatch: {record["name"]}')
        staged.rename(path)
    return path


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('destination', type=Path)
    p.add_argument('--archive-cache', type=Path, required=True)
    args = p.parse_args()
    target, cache = args.destination.resolve(), args.archive_cache.resolve()
    if target.exists():
        p.error('destination must not exist')
    if not target.parent.is_dir():
        p.error('destination parent must exist')
    meta = json.loads((ROOT / 'evidence/analysis-tools-stage36.json').read_text())
    jdk = archive(cache, meta['jdk'], meta['jdk']['name'])
    ghidra = archive(cache, meta['ghidra'], meta['ghidra']['name'])
    debs = [archive(cache, r, Path('debs') / r['name']) for r in meta['debian']]
    acpica = [archive(cache, r, Path("acpica-bin") / r["name"]) for r in meta["acpica_upstream"]]
    with tempfile.TemporaryDirectory(dir=target.parent) as temp:
        staged = Path(temp) / 'tools'
        staged.mkdir()
        with tarfile.open(jdk) as t:
            t.extractall(staged / 'jdk25', filter='data')
        with zipfile.ZipFile(ghidra) as z:
            for m in z.infolist():
                path = PurePosixPath(m.filename)
                if path.is_absolute() or '..' in path.parts or stat.S_ISLNK(m.external_attr >> 16):
                    raise ValueError('unsafe Ghidra archive path')
        subprocess.run(['unzip', '-q', str(ghidra), '-d', str(staged / 'ghidra12')], check=True)
        scratch = staged / 'tmp'
        scratch.mkdir()
        env = dict(os.environ, TMPDIR=str(scratch))
        for path in debs:
            subprocess.run(['dpkg-deb', '-x', str(path), str(staged / 'deb-root')], check=True, env=env)
        bin_dir = staged / "acpica-bin"
        bin_dir.mkdir()
        for path in acpica:
            out = bin_dir / path.name
            shutil.copyfile(path, out)
            out.chmod(0o755)
        # Never execute package maintainer scripts or modify host OS paths.
        staged.rename(target)
    print('Verified and installed all eleven pinned artifacts into', target)
    print('Use the isolated environment described in docs/STAGE36.md.')


if __name__ == '__main__':
    main()
