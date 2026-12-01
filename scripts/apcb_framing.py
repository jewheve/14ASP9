#!/usr/bin/env python3
"""Read-only structural validation of APCB V3 candidates; export counts, not configuration."""
import collections, hashlib, json, pathlib, struct, sys
from amd_directory_inventory import EXPECTED, scan


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def parse(b):
    require(len(b) >= 128, 'short header')
    magic, h, version, size = struct.unpack_from('<4sHHI', b)
    require(magic == b'APCB' and h == 128 and version == 0x30, 'base header')
    require(size == len(b), 'total size')
    require(b[32:36] == b'ECB2' and b[124:128] == b'BCPA', 'extended signatures')
    require(struct.unpack_from('<H', b, 40)[0] == 0x12, 'extended version')
    require(struct.unpack_from('<I', b, 44)[0] == h-32, 'extended size')
    require(sum(b) % 256 == 0, 'checksum')
    groups = []
    p = h
    while p < size:
        require(size-p >= 16, 'group header bounds')
        sig, gid, gh, gv, _, gn = struct.unpack_from('<4sHHHHI', b, p)
        require(gh == 16 and gv == 1 and gh <= gn <= size-p, 'group bounds/version')
        require(all(32 <= c <= 126 for c in sig), 'group signature')
        q, end = p+gh, p+gn
        count = 0
        while q < end:
            require(end-q >= 16, 'entry header bounds')
            eg, _, en, _ = struct.unpack_from('<HHHH', b, q)
            require(eg == gid and 16 <= en <= end-q and en % 4 == 0, 'entry bounds/group')
            q += en
            count += 1
        require(q == end, 'entry termination')
        groups.append(dict(signature=sig.decode('ascii'), length=gn, entries=count))
        p = end
    require(p == size and groups, 'group termination')
    return groups


def independent_counts(b):
    # Separate cursor walk with integer slices rather than struct unpacking.
    p = int.from_bytes(b[4:6], 'little')
    end = int.from_bytes(b[8:12], 'little')
    result = []
    while p < end:
        n = int.from_bytes(b[p+12:p+16], 'little')
        require(16 <= n <= end-p, 'independent group bounds')
        q = p+16
        count = 0
        while q < p+n:
            m = int.from_bytes(b[q+4:q+6], 'little')
            require(16 <= m <= p+n-q, 'independent entry bounds')
            q += m
            count += 1
        require(q == p+n, 'independent entry end')
        result.append(dict(signature=b[p:p+4].decode('ascii'), length=n, entries=count))
        p += n
    require(p == len(b), 'independent total')
    return result


def negative_tests(b):
    # Corrupt structural fields in local synthetic copies, never output them.
    cases = [b[:-1]]
    for off in (0, 4, 6, 8, 32, 40, 44, 124, 134, 140, 144, 148):
        m = bytearray(b)
        m[off] ^= 1
        # Preserve arithmetic checksum to test framing checks in isolation.
        m[16] = (m[16]-sum(m)) % 256
        cases.append(bytes(m))
    m = bytearray(b)
    m[-1] ^= 1
    cases.append(bytes(m))
    for sample in cases:
        try:
            parse(sample)
        except ValueError:
            continue
        raise ValueError('malformed sample accepted')
    return len(cases)


def main():
    fd = pathlib.Path(sys.argv[1]).read_bytes()
    require(sha(fd) == EXPECTED, 'wrong FD')
    records, _ = scan(fd)
    result = []
    tested = set()
    negative = 0
    for r in records:
        if r['magic'] != 'APCB':
            continue
        b = fd[r['offset']:r['offset']+r['length']]
        groups = parse(b)
        require(groups == independent_counts(b), 'walker disagreement')
        result.append(dict(offset=r['offset'], length=len(b), sha256=sha(b), groups=groups))
        if r['sha256'] not in tested:
            negative += negative_tests(b)
            tested.add(r['sha256'])
    summary = dict(copies=len(result), unique_hashes=len(tested), bytes=sum(r['length'] for r in result), groups=sum(len(r['groups']) for r in result), entries=sum(g['entries'] for r in result for g in r['groups']), negative_tests_rejected=negative)
    print(json.dumps(dict(source_sha256=EXPECTED, records=result, summary=summary, scope='APCB V3 header/group/entry framing only; no payload, settings, signature verification or runtime proof'), indent=2))


if __name__ == '__main__':
    main()
