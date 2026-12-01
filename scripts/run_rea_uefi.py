#!/usr/bin/env python3
"""Use local REA 7.0.0 to inspect and extract the two pinned UEFI streams."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from pcd_inventory import amd_stream
from verify_pmf7 import pinned
from verify_rea_apob import FD, MAIN
from verify_spd_cache_read import need


def run(rea, fd, main, output):
    rea, fd, main, output = (path.resolve() for path in (rea, fd, main, output))
    fd_bytes = pinned(fd, FD)
    pinned(main, MAIN)
    output.mkdir(mode=0o700)
    amd = output / "amd-pei.bin"
    amd.write_bytes(amd_stream(fd_bytes))

    with tempfile.TemporaryDirectory(dir=output, prefix="rea-runtime-") as private:
        root = Path(private)
        for directory in ("tmp", "config", "cache"):
            (root / directory).mkdir(mode=0o700)
        env = dict(os.environ, TMPDIR=str(root / "tmp"), XDG_CONFIG_HOME=str(root / "config"),
                   XDG_CACHE_HOME=str(root / "cache"))
        version = subprocess.run([rea, "--version"], env=env, capture_output=True, text=True,
                                 check=True, timeout=30).stdout.strip()
        need(version == "7.0.0", "REA version must match verified runtime")
        tasks = (
            ("fd", "inspect-uefi-firmware", fd),
            ("main", "inspect-uefi-firmware", main),
            ("amd", "inspect-uefi-firmware", amd),
            ("nvram", "inspect-uefi-nvram", fd),
            ("extract", "extract-uefi-firmware", fd, output / "extracted"),
            ("amd-extract", "extract-uefi-firmware", amd, output / "amd-extracted"),
        )
        for name, operation, *arguments in tasks:
            print(f"REA {name}", file=sys.stderr, flush=True)
            with (output / f"{name}.json").open("xb") as report:
                subprocess.run([rea, operation, *arguments, "--json", "--no-retain"],
                               env=env, stdout=report, check=True, timeout=180)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rea", type=Path)
    parser.add_argument("fd", type=Path)
    parser.add_argument("decoded_main", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    run(args.rea, args.fd, args.decoded_main, args.output)


if __name__ == "__main__":
    main()
