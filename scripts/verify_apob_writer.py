#!/usr/bin/env python3
"""Compare the full original APOB writer and ordinary lookup helpers offline."""
import argparse
import ctypes as c
import hashlib
from itertools import product
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from typing import NamedTuple

from verify_amd_map_builder import WideCPU
from verify_apob_memory_map import check_llvm, hob
from verify_pmf7 import pinned
from verify_rea_apob import APOB_HOB, BASE, SOC
from verify_spd_cache_read import ROOT, SAVED_REGISTERS, STACK, STOP, code_ranges, need

RANGES = ((0x1484, 0x1607), (0xc46, 0xc75), (0x5686, 0x56bb),
          (0x11a7, 0x11e0), (0xa6d, 0xace), (0x9f2, 0xa16))
HOB, PAYLOAD = 0x4000, 0x6000
GUID = APOB_HOB.bytes_le
GUID_VA = 0x09bd9a60
LOGS = {0x09bda278: 1, 0x09bda294: 4, 0x09bda2b0: 6, 0x09bda188: 7,
        0x09bda2c8: 9, 0x09bda2f4: 13, 0x09bda30c: 16, 0x09bda324: 17}
INTERNAL = {BASE + r[0] for r in RANGES[1:]} | {0x09bd16fb}


class Fixture(NamedTuple):
    cpuid: int
    hobs: bytes
    found: bool
    address: int
    signature: int
    lengths: tuple
    available: bool
    copy_nonzero: bool


class WriterCPU(WideCPU):
    def __init__(self, code, image, fixture, align):
        super().__init__(code, image, (0,), None, 0)
        self.pc = BASE + RANGES[0][0]
        self.start_stack = STACK - align
        self.r["esp"] = self.start_stack
        self.store(self.start_stack, STOP, 4)
        self.mem[HOB:HOB + len(fixture.hobs)] = fixture.hobs
        self.fixture = fixture
        self.events = []
        self.reads = 0
        self.existing = 0
        self.copy = (0, 0)
        self.allocation = (0, 0)

    def load(self, address, size):
        f = self.fixture
        lo = f.address & 0xffffffff
        if address == lo and size == 4:
            need(f.found, "unexpected APOB signature read")
            self.events.append(8)
            return f.signature
        if address == lo + 8 and size == 4:
            need(f.found and self.reads < len(f.lengths), "unexpected APOB length read")
            self.events.append(10)
            value = f.lengths[self.reads]
            self.reads += 1
            return value
        if BASE <= address <= BASE + len(self.image) - size:
            off = address - BASE
            return int.from_bytes(self.image[off:off + size], "little")
        return super().load(address, size)

    def step(self):
        if self.pc == 0x09bd2122:
            value = self.load(self.r['esp'] + 0x10, 4)
            need(self.r['eax'] == (0 if value else 0x80000003), "wrong HOB lookup status")
            self.existing = value - HOB if value else 0
        end, op, args = self.code[self.pc]
        if op not in ('leave', 'sete', 'jecxz', 'cpuid'):
            return super().step()
        self.visited.add(self.pc)
        self.pc = end
        if op == 'leave':
            self.r['esp'] = self.r['ebp']
            self.r['ebp'] = self.pop()
        elif op == 'sete':
            self.write(args[0], int(self.z))
        elif op == 'jecxz':
            if not self.r['ecx']:
                self.pc = int(args[0], 0)
        else:
            need(self.r['eax'] == 0x80000001, "wrong CPUID leaf")
            self.events.append(2)
            self.r.update(eax=self.fixture.cpuid, ebx=0x12873456, ecx=0xabcdef01, edx=0x23781234)

    def call(self, target):
        f, st = self.fixture, self.r['esp']
        ecx, edx = self.r['ecx'], self.r['edx']
        if target in INTERNAL:
            self.push(self.pc)
            self.pc = target
        elif target == 0x09bd16a4:
            self.events.append(3)
            self.r['eax'] = HOB
        elif target == 0x09bd6169:
            need((self.load(st, 4), self.load(st + 4, 4)) == (0x80000000, 0), 'wrong log arguments')
            code = LOGS[self.load(st + 8, 4)]
            if code == 7:
                need(self.load(st + 12, 4) == f.address & 0xffffffff, 'wrong address log')
            self.events.append(code)
        elif target == 0x09bd5c8f:
            need((ecx & 255, edx & 255) == (0x61, 0xff), 'wrong directory request')
            slots = tuple(self.load(st + i, 4) for i in (4, 8, 12, 16))
            need(slots == tuple(st + i for i in (0x28, 0x34, 0x24, 0x2c)), 'wrong directory outputs')
            if f.found:
                self.store(slots[-1], f.address, 8)
            self.write('al', int(f.found))
            self.events.append(5)
        elif target == 0x09bd614a:
            self.events.append({0x20320302: 11, 0x20320303: 12}[ecx])
        elif target == 0x09bd1766:
            need((ecx, edx) == (GUID_VA, 4096), 'wrong GUID request')
            self.events.append(14)
            self.r['eax'] = PAYLOAD if f.available else 0
        elif target == 0x09bd1676:
            need(ecx == PAYLOAD and self.load(st, 4) == 4096, 'wrong copy request')
            need(self.load(edx, 1) == 1, 'wrong support byte')
            self.copy = (self.load(edx + 8, 8), self.load(edx + 4, 4))
            self.events.append(15)
            self.r['eax'] = PAYLOAD if f.copy_nonzero else 0
        elif target == 0x09bd1798:
            need(self.load(st + 12, 4) == 0, 'wrong allocation high word')
            self.allocation = (self.load(st, 8), self.load(st + 8, 4))
            self.events.append(18)
        else:
            raise ValueError(f'unexpected original call {target:#x}')

    def project(self):
        for _ in range(1800):
            if self.pc == STOP:
                break
            self.step()
        need(self.pc == STOP and self.r['esp'] == self.start_stack + 4, 'original stack mismatch')
        need(all(self.r[k] == v for k, v in SAVED_REGISTERS.items()), 'callee-saved register mismatch')
        return (self.r['eax'], self.existing, bool(self.existing), self.reads,
                tuple(self.events), *self.copy, *self.allocation)


class Input(c.Structure):
    _fields_ = [('cpuid_eax', c.c_uint32), ('hob_list', c.POINTER(c.c_uint8)),
                ('hob_bytes', c.c_size_t), ('directory_address', c.c_uint64),
                ('signature', c.c_uint32), ('lengths', c.c_uint32 * 5),
                ('directory_found', c.c_bool), ('guid_available', c.c_bool), ('copy_nonzero', c.c_bool)]


class Result(c.Structure):
    _fields_ = [('status', c.c_uint32), ('existing_payload_offset', c.c_uint32),
                ('existing_hob', c.c_bool), ('length_reads', c.c_uint8), ('event_count', c.c_uint8),
                ('events', c.c_uint8 * 24), ('copy_address', c.c_uint64), ('copy_length', c.c_uint32),
                ('allocation_address', c.c_uint64), ('allocation_length', c.c_uint32)]

    def project(self):
        return (self.status, self.existing_payload_offset, self.existing_hob,
                self.length_reads, tuple(self.events[:self.event_count]), self.copy_address,
                self.copy_length, self.allocation_address, self.allocation_length)


def fixtures():
    end = hob(0xffff, b'')
    handoff = hob(1, bytes(48))
    wrongs = b''.join(hob(4, GUID[:i] + bytes([GUID[i] ^ 1]) + GUID[i+1:] + bytes(16))
                     for i in (0, 4, 8, 12))
    match = hob(4, GUID + bytes(16))
    lists = (end, handoff + wrongs + end, match + end,
             handoff + wrongs + match + match + end,
             handoff + match + wrongs + end)
    transitions = [(n,) * 5 for n in (0, 0xffffffff, 1, 4095, 4096, 4097, 0xfffff001)]
    transitions += [(0, 0xffffffff, 0, 1, 4097), (0, 0xffffffff, 4096, 77, 4097),
                    (0, 4096, 0, 0xffffffff, 1), (0xffffffff, 1, 0xffffffff, 0, 0),
                    (0xffffffff, 0, 4096, 4096, 1), (1, 0, 0xffffffff, 1, 1),
                    (1, 0xffffffff, 0x12345678, 0, 0)]
    for cpu, hh, found, sig, lengths, a, copy in product(
            (0x00660f00, 0xf0660fff, 0x00b40f00, 0x00670f00), lists, (False, True),
            (0, 0x424f5041), transitions, (False, True), (False, True)):
        yield Fixture(cpu, hh, found, 0x09f00000 if copy else 0x1234567809f00000,
                      sig, lengths, a, copy)


def compare(path, llvm):
    image = pinned(path, SOC)
    need(image[GUID_VA - BASE:GUID_VA - BASE + 16] == GUID, 'wrong pinned GUID')
    code = code_ranges(path, image, BASE, RANGES)
    if llvm:
        check_llvm(code, image, llvm, BASE)
    cases = list(fixtures())
    visited = set()
    digest = hashlib.sha256()
    counts = {'cpuid_skips': 0, 'existing_hob_skips': 0, 'directory_calls': 0,
              'guid_requests': 0, 'double_diagnostic_cases': 0}
    originals = []
    for index, f in enumerate(cases):
        cpu = WriterCPU(code, image, f, (index % 2) * 4)
        original = cpu.project()
        visited.update(cpu.visited)
        originals.append(original)
        events = original[4]
        counts['cpuid_skips'] += events == (1, 2)
        counts['existing_hob_skips'] += bool(original[2])
        counts['directory_calls'] += 5 in events
        counts['guid_requests'] += 14 in events
        counts['double_diagnostic_cases'] += 11 in events and 12 in events
        digest.update(repr((f, original)).encode())
    with tempfile.TemporaryDirectory(prefix='apob-writer-') as tmp:
        for opt in ('-O0', '-O2'):
            library = Path(tmp) / ('writer' + opt + '.so')
            subprocess.run(['gcc', opt, '-std=c11', '-Wall', '-Wextra', '-Werror', '-Wconversion',
                            '-pedantic', '-fsanitize=undefined', '-fno-sanitize-recover=undefined',
                            '-fPIC', '-shared', '-I', str(ROOT / 'include'),
                            str(ROOT / 'models/apob_writer.c'), '-o', str(library)], check=True)
            model = c.CDLL(str(library)).apob_writer_model
            model.argtypes = [c.POINTER(Input), c.POINTER(Result)]
            model.restype = c.c_bool
            for f, original in zip(cases, originals):
                hh = (c.c_uint8 * len(f.hobs)).from_buffer_copy(f.hobs)
                inp = Input(f.cpuid, hh, len(hh), f.address, f.signature, (c.c_uint32 * 5)(*f.lengths),
                            f.found, f.available, f.copy_nonzero)
                out = Result()
                need(model(c.byref(inp), c.byref(out)) and out.project() == original,
                     f'writer projection differs: {f!r} {out.project()!r} {original!r}')
            # Host-only bounds tests, explicitly not claims about the vendor function.
            for malformed in (b'', hob(1, b'')[:-1], struct.pack('<HHI', 1, 0, 0), hob(4, b'') + hob(0xffff, b'')):
                hh = (c.c_uint8 * len(malformed)).from_buffer_copy(malformed)
                inp = Input(0, hh, len(hh), 0, 0, (c.c_uint32 * 5)(), False, False, False)
                need(not model(c.byref(inp), c.byref(Result())), 'host fixture bounds rejected incorrectly')
    return {'image_sha256': SOC, 'ranges': RANGES, 'builds': ['-O0', '-O2'],
            'cases_per_build': len(cases), 'instruction_starts': len(code),
            'visited_instruction_starts': len(visited), 'unvisited_rvas': sorted(p - BASE for p in code.keys() - visited),
            'llvm_boundaries_checked': len(code) if llvm else 0, 'host_bounds_cases_per_build': 4,
            'outcomes': counts, 'fixture_projection_sha256': digest.hexdigest(),
            'scope': 'Complete writer control flow with original CPU predicate and HOB scan; synthetic CPUID, memory, directory and allocation services, ordered calls and selected fields only.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inventory', type=Path)
    parser.add_argument('--llvm-library', type=Path, default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'))
    args = parser.parse_args()
    print(json.dumps(compare(args.inventory / 'local-only/pe' / f'{SOC}.efi', args.llvm_library), indent=2))


if __name__ == '__main__':
    main()
