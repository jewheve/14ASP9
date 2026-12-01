#!/usr/bin/env python3
"""Identify the banked IT557x payload in the hash-pinned Lenovo update."""

import argparse
import hashlib
import json
import re
from pathlib import Path

from extract_fd import FD_SHA
from verify_pmf7 import pinned

EC_SHA = "b9145f23558549d16489fce4279b498d5f45049539584c6d8f117a2f1e638a5c"
BANK_BYTES = 0x8000
EC_BYTES = 4 * BANK_BYTES
HEADER_DISTANCE = 0x50
VECTORS = (0x00, 0x03, 0x0b, 0x13, 0x1b, 0x23, 0x2b)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def identify(fd):
    # The ITE image label anchors the offset; the adjacent fills corroborate
    # the proposed range in the FD stream.
    marker = b"ITE EC-V14.4\0"
    signature = fd.index(marker)
    if fd.find(marker, signature + 1) != -1:
        raise ValueError("ambiguous ITE image marker")
    start = signature - HEADER_DISTANCE
    end = start + EC_BYTES
    if start < 4096 or end + 4096 > len(fd):
        raise ValueError("out-of-bounds ITE image")
    if fd[start - 4096:start] != b"\xff" * 4096 or fd[end:end + 4096] != b"\xff" * 4096:
        raise ValueError("ITE image boundaries not corroborated by adjacent fills")
    image = fd[start:end]
    if digest(image) != EC_SHA:
        raise ValueError("unexpected ITE image digest")
    if fd.count(image) != 1:
        raise ValueError("ambiguous exact EC image range")
    return start, image


def vector_targets(image):
    rows = []
    for pc in VECTORS:
        if image[pc] != 0x02:
            raise ValueError("missing LJMP at vector")
        hi, lo = image[pc + 1:pc + 3]
        target = hi * 256 + lo
        if not 0x20 <= target < BANK_BYTES or image[target] == 0xff:
            raise ValueError("invalid common-bank vector destination")
        rows.append({"code": pc, "target": target})
    return rows


def label(image, prefix):
    metadata = image[BANK_BYTES:BANK_BYTES + 0x100]
    match = re.search(rb"(?:^|\x00)" + re.escape(prefix) + rb"([A-Za-z0-9 .:_-]+)\$?\x00", metadata)
    if not match:
        raise ValueError(f"missing expected EC label {prefix!r}")
    return match[1].decode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fd", type=Path)
    parser.add_argument("--local-views", type=Path,
                        help="create a new local-only directory with the image and analysis views")
    args = parser.parse_args()
    fd = pinned(args.fd, FD_SHA)
    start, image = identify(fd)
    regions = [image[p:p + BANK_BYTES] for p in range(0, EC_BYTES, BANK_BYTES)]
    vectors = vector_targets(image)
    metadata = {
        "oem": label(image, b"OEM:"),
        "customer": label(image, b"Guest:"),
        "soc": label(image, b"SOC:").strip(),
        "project": label(image, b"Project:"),
        "version": label(image, b"ECVer:"),
    }
    release = re.search(rb"\x00(PSEC[0-9]{2}WW)\$\x00", regions[1][:0x100])
    if not release:
        raise ValueError("missing EC release marker")
    metadata["release"] = release[1].decode("ascii")
    if args.local_views is not None:
        args.local_views.mkdir()
        (args.local_views / "ec-candidate.bin").write_bytes(image)
        for index, bank in enumerate(regions[1:]):
            (args.local_views / f"common-bank{index}.bin").write_bytes(regions[0] + bank)
    print(json.dumps({
        "fd_sha256": FD_SHA,
        "image_offset": start,
        "image_end_exclusive": start + len(image),
        "image_bytes": len(image),
        "image_sha256": EC_SHA,
        "labels": metadata,
        "regions": [
            {"fd_offset": start + index * BANK_BYTES, "bytes": BANK_BYTES,
             "inferred_code_base": 0 if index == 0 else BANK_BYTES, "sha256": digest(bank)}
            for index, bank in enumerate(regions)
        ],
        "common_vectors": vectors,
        "scope": "static extraction and inferred logical banking; running version, physical placement and full instruction coverage unverified",
    }, indent=2))


if __name__ == "__main__":
    main()
