#!/usr/bin/env python3
"""Interpret the pinned cold-entry PHIT slice and compose original HOB services."""
import argparse
import ctypes as c
import hashlib
from itertools import product
import json
from pathlib import Path
import subprocess
import tempfile

from verify_amd_map_builder import WideCPU
from verify_apob_memory_map import check_llvm
from verify_pei_core_hob import (CORE, BASE, RANGES as SERVICE_RANGES, CoreCPU,
                                 Arena, CoreResult, model_arena, core_models, invoke_core,
                                 ActualServiceCPU, composed_model, Fixture, SOC_RANGES, WRITER_RANGES, SOC, SOC_BASE)
from verify_pmf7 import pinned
from verify_spd_cache_read import ROOT, STACK, code_ranges, need

START, END = 0x09b019af, 0x09b01a35
RANGES = ((START - BASE, END - BASE),)
SEC, FRAME, SP = 0x3800, 0x3600, STACK - 0x300
CAPACITY = 0x1200
GUARD = 8
INITIAL = bytes((i * 53 + 17) % 256 for i in range(CAPACITY + 2 * GUARD))


class PhitCPU(WideCPU):
    def __init__(self, code, image, base, size):
        super().__init__(code, image, (0,), None, 0)
        self.pc = START
        self.r.update(esp=SP, ebp=FRAME, ebx=0)
        if len(self.mem) < base + len(INITIAL) + GUARD:
            self.mem.extend(bytes(base + len(INITIAL) + GUARD - len(self.mem)))
        self.mem[base-GUARD:base-GUARD+len(INITIAL)] = INITIAL
        self.store(FRAME+8, SEC, 4)
        self.store(SEC+0x14, base, 4)
        self.store(SEC+0x18, size, 4)
        self.store(SP+0xb9, 0xa5, 1)
        self.base = base

    def call(self, target):
        raise ValueError('unexpected call in PHIT slice')

    def project(self):
        for _ in range(100):
            if self.pc == END:
                break
            self.step()
        need(self.pc == END and self.r['esp'] == SP, 'slice boundary or stack mismatch')
        need(self.load(SP+0xb4, 4) == self.base and self.load(SP+0xb9, 1) == 0,
             'unexpected private-state handoff field')
        need(self.load(SP+0x54, 4) == SP+0xc8, 'unexpected services pointer setup')
        return bytes(self.mem[self.base-GUARD:self.base-GUARD+len(INITIAL)])


def compare(inventory, llvm):
    path = inventory/'local-only/pe'/f'{CORE}.efi'
    image = pinned(path, CORE)
    code = code_ranges(path, image, BASE, RANGES)
    check_llvm(code, image, llvm, BASE)
    services = code_ranges(path, image, BASE, SERVICE_RANGES)
    check_llvm(services, image, llvm, BASE)
    socpath = inventory/'local-only/pe'/f'{SOC}.efi'
    soc = pinned(socpath, SOC)
    combo = dict(services)
    combo.update(code_ranges(socpath, soc, SOC_BASE, SOC_RANGES+WRITER_RANGES))
    direct, composed, full, visited = [], [], [], set()
    digest = hashlib.sha256()
    sizes = (0, 1, 63, 64, 65, 111, 112, 119, 120, 4175, 4176, 4224,
             0xffff, 0xffff0000, 0xffffffff)
    for base, size in product((0x4000, 0x10000, 0x11000), sizes):
        cpu = PhitCPU(code, image, base, size)
        result = cpu.project()
        visited.update(cpu.visited)
        direct.append((base, size, result))
        digest.update(repr((base, size, result[:72])).encode())
    for base, size, seq in product((0x4000, 0x10000),
                                    (64, 111, 112, 119, 120, 4183, 4184, 4231, 4232),
                                    (((4, 4120), (2, 48)), ((4, 25), (2, 48)),
                                     ((2, 48), (4, 0xffff)), ((4, 0), (2, 48)))):
        data = PhitCPU(code, image, base, size).project()
        outcomes = []
        getter = CoreCPU(services, image, base, data, 0, 0, True)
        status, ptr, data = getter.project()
        outcomes.append((status, ptr))
        for kind, length in seq:
            cpu = CoreCPU(services, image, base, data, kind, length)
            status, ptr, data = cpu.project()
            outcomes.append((status, ptr))
        composed.append((base, size, seq, outcomes, data))
        digest.update(repr((base, size, seq, outcomes, hashlib.sha256(data).hexdigest())).encode())
    for size, lengths, copy, cpuid in product((64,111,112,4183,4184,4231,4232,4500),
            ((0,)*5,(4096,)*5,(0,0xffffffff,4096,77,4097)), (False,True),
            (0x00660f00,0x00b40f00)):
        data = PhitCPU(code, image, 0x4000, size).project()
        fixture = Fixture(cpuid,data[GUARD:GUARD+64],True,0x09f00000,0x424f5041,lengths,False,copy)
        result = ActualServiceCPU(combo,soc,fixture,data).project_all()
        full.append((size,fixture,result))
        digest.update(repr((size,fixture,result[:3],hashlib.sha256(result[3]).hexdigest())).encode())
    with tempfile.TemporaryDirectory(prefix='phit-') as temp:
        for opt in ('-O0', '-O2'):
            libpath = Path(temp)/('phit'+opt+'.so')
            subprocess.run(['gcc', opt, '-std=c11', '-Wall', '-Wextra', '-Werror', '-Wconversion',
                            '-pedantic', '-fsanitize=undefined', '-fno-sanitize-recover=undefined',
                            '-fPIC', '-shared', '-I', str(ROOT/'include'), str(ROOT/'models/pei_core_phit.c'),
                            str(ROOT/'models/pei_core_hob.c'), str(ROOT/'models/apob_hob_build.c'),
                            str(ROOT/'models/apob_writer.c'), '-o', str(libpath)], check=True)
            lib = c.CDLL(str(libpath)); init = lib.pei_core_init_phit_model
            init.argtypes = [c.POINTER(Arena), c.c_uint32]; init.restype = c.c_bool
            create, get = core_models(lib)
            for base, size, expected in direct:
                buf, arena = model_arena(INITIAL, base)
                need(init(c.byref(arena), size) and bytes(buf) == expected, 'PHIT bytes differ')
            for base, size, seq, outcomes, expected in composed:
                buf, arena = model_arena(INITIAL, base)
                need(init(c.byref(arena), size), 'PHIT init rejected')
                result = CoreResult()
                need(get(c.byref(arena), c.byref(result)), 'GetHobList rejected')
                actual = [(result.status, result.address)]
                for kind, length in seq:
                    actual.append(invoke_core(create, arena, kind, length))
                need(actual == outcomes and bytes(buf) == expected, 'composed PHIT/HOB differs')
            for size, fixture, expected in full:
                buf, arena = model_arena(INITIAL, 0x4000)
                need(init(c.byref(arena),size), 'full-chain PHIT init rejected')
                need(composed_model(lib,fixture,bytes(buf))==expected, 'full PHIT/APOB chain differs')
            buf, arena = model_arena(INITIAL, 0x4000); arena.capacity = 63
            need(not init(c.byref(arena), 64) and bytes(buf) == INITIAL, 'host bounds guard differs')
    need(visited == set(code), 'unvisited PHIT instruction start')
    return {'image_sha256': CORE, 'ranges': RANGES, 'builds': ['-O0','-O2'],
            'direct_cases_per_build': len(direct), 'composed_cases_per_build': len(composed),
            'composed_service_calls_per_build': len(composed)*3, 'full_apob_chain_cases_per_build':len(full),
            'soc_image_sha256':SOC, 'host_bounds_cases_per_build': 1,
            'instruction_starts': len(code), 'visited_instruction_starts': len(visited),
            'fixture_projection_sha256': digest.hexdigest(),
            'scope': 'Cold-entry PHIT slice only, bounded synthetic SEC handoff and guarded HOB arena; native original get/create instruction interpretation composed with host models.'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory', type=Path)
    p.add_argument('--llvm-library', type=Path, default=Path('/lib/x86_64-linux-gnu/libLLVM-19.so'))
    a = p.parse_args()
    print(json.dumps(compare(a.inventory, a.llvm_library), indent=2))

if __name__ == '__main__': main()
