#!/usr/bin/env python3
"""Extract only the hash-pinned FD member from PSCN24WW, without running the updater."""
import argparse
import ctypes as c
import ctypes.util
import hashlib
import pathlib

UPDATER_SHA = '1db5bd13ad8e623c5df646aa8dbd3468e9838d58785e1d638326945a5e20f0a2'
FD_SHA = '5fc3f0eab82755b04b6cf98398281c72f21c7af83a5430666e925e3201a88dff'
FD_SIZE = 35611176
MEMBER = b'WinPSCN24WW.fd'


def extract(updater):
    if len(updater) != 19032152 or hashlib.sha256(updater).hexdigest() != UPDATER_SHA:
        raise ValueError('wrong updater')
    data = updater[0x3c106d:0x1223efb]
    if not data.startswith(b'7z\xbc\xaf\x27\x1c'):
        raise ValueError('wrong archive signature')
    name = ctypes.util.find_library('archive')
    if not name:
        raise RuntimeError('libarchive shared library required')
    a = c.CDLL(name)
    ptr = c.c_void_p
    for symbol, args, result in (
        ('archive_read_new', [], ptr),
        ('archive_read_support_filter_all', [ptr], c.c_int),
        ('archive_read_support_format_7zip', [ptr], c.c_int),
        ('archive_read_open_memory', [ptr, ptr, c.c_size_t], c.c_int),
        ('archive_read_next_header', [ptr, c.POINTER(ptr)], c.c_int),
        ('archive_entry_pathname', [ptr], c.c_char_p),
        ('archive_entry_size', [ptr], c.c_int64),
        ('archive_entry_filetype', [ptr], c.c_uint),
        ('archive_read_data', [ptr, ptr, c.c_size_t], c.c_ssize_t),
        ('archive_read_data_skip', [ptr], c.c_int),
        ('archive_read_free', [ptr], c.c_int),
    ):
        fn = getattr(a, symbol)
        fn.argtypes, fn.restype = args, result
    archive = a.archive_read_new()
    if not archive:
        raise RuntimeError('archive allocation failed')
    raw = c.create_string_buffer(data)
    entry = ptr()
    found = None
    try:
        if a.archive_read_support_filter_all(archive) != 0 or a.archive_read_support_format_7zip(archive) != 0 or a.archive_read_open_memory(archive, raw, len(data)) != 0:
            raise ValueError('archive open failed')
        while True:
            status = a.archive_read_next_header(archive, c.byref(entry))
            if status == 1:
                break
            if status != 0:
                raise ValueError('archive header error')
            if a.archive_entry_pathname(entry) != MEMBER:
                if a.archive_read_data_skip(archive) != 0:
                    raise ValueError('archive skip error')
                continue
            if found is not None or a.archive_entry_filetype(entry) != 0o100000 or a.archive_entry_size(entry) != FD_SIZE:
                raise ValueError('unexpected FD member')
            buf = c.create_string_buffer(65536)
            out = bytearray()
            while True:
                n = a.archive_read_data(archive, buf, len(buf))
                if n == 0:
                    break
                if n < 0 or len(out) + n > FD_SIZE:
                    raise ValueError('archive data error')
                out.extend(buf.raw[:n])
            found = bytes(out)
    finally:
        a.archive_read_free(archive)
    if found is None or len(found) != FD_SIZE or hashlib.sha256(found).hexdigest() != FD_SHA:
        raise ValueError('FD hash mismatch')
    return found


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('updater', type=pathlib.Path)
    p.add_argument('output', type=pathlib.Path)
    args = p.parse_args()
    fd = extract(args.updater.read_bytes())
    with args.output.open('xb') as f:
        f.write(fd)
    print('Verified FD SHA-256:', FD_SHA)


if __name__ == '__main__':
    main()
