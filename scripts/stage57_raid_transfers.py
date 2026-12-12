"""Compare the two RAID splitters with a block-intersection oracle on fixture data.

All lower calls terminate here. A pair of integer tokens identifies each synthetic
buffer. The optional byte store is a Python bytearray, never a file or device.
"""
from collections import Counter
from itertools import product
from struct import pack_into, unpack_from

from stage57_raid_cells import Cells, S, T, STACK, prepare
from verify_setup_map import require

AHCI, NVME = 9, 0x16
OUTER = {AHCI: 0x2b540, NVME: 0x115d0}
INNER = {AHCI: 0x2b214, NVME: 0x110b0}
BLOCKS = ((AHCI, 512, 2), (AHCI, 2048, 2), (AHCI, 4096, 2),
          (NVME, 512, 8), (NVME, 4096, 8))
OBJECT, CONTEXT = 0x16000, 0x16200
DATA, TEMP, PAIR, BOUNCE = 0x100000, 0x200000, 0x300000, 0x400000
SLICES = ((0x115d0, 0x11a16), (0x2b540, 0x2b8c8),
          (0x1c344, 0x1c6ff), (0x1c944, 0x1c986),
          (0x24f61, 0x24f97), (0x25068, 0x2507a),
          (0x2518d, 0x251c3), (0x20f89, 0x20f9a))


def compile_rows(code):
    return prepare(code, SLICES)


class Trace(Cells):
    def __init__(self, rows, kind, size, group, failures=None, store=None, payload=None):
        super().__init__(rows)
        self.kind = kind
        self.size = size
        self.events = []
        self.attempts = 0
        self.failures = failures or {}
        self.store = store
        self.buffers = {DATA: payload, TEMP: bytearray(size)} if store is not None else {}
        self.put(T+0x50, OBJECT)
        self.put(OBJECT+0x88, CONTEXT)
        self.put(CONTEXT+6, kind, 2)
        self.put(OBJECT+0x80, group, 4)
        self.put(OBJECT+0x98, size, 2)
        self.put(OBJECT+0xa0, TEMP)
        self.put(OBJECT+0xb0, BOUNCE)

    def view(self, pos, length):
        for base, data in self.buffers.items():
            i = pos-base
            if 0 <= i <= len(data)-length:
                return memoryview(data)[i:i+length]
        raise ValueError('outside fixture buffer')

    def call(self, pc, target):
        r = self.reg
        if target == 0x4af4:
            return super().call(pc, target)
        if target == OUTER[self.kind]:
            self.attempts += 1
            sp = r['rsp']
            r['rsp'] -= 8
            self.run(target)
            require(r['rsp'] == sp-8, 'splitter stack')
            r['rsp'] = sp
        elif target == 0x363b0:
            dest, src, n = r['rcx'], r['rdx'], r['r8']
            self.events.append(('copy', dest, src, n))
            if self.store is not None:
                self.view(dest, n)[:] = self.view(src, n)
            r['rax'] = dest
        else:
            require(target == INNER[self.kind] and r['rdx'] == 1, 'lower target or key')
            mode, n, pos, token = r['rcx'], r['r8'], r['r9'], self.get(r['rsp']+0x20)
            self.events.append(('request', mode, n, pos, token))
            r['rax'] = self.failures.get(len(self.events)-1, 0)
            if self.store is not None and not (r['rax'] & 0xffff):
                addr = token
                if self.kind == NVME:
                    addr = TEMP if token == BOUNCE else DATA+(token-PAIR)
                off, size = pos*self.size, n*self.size
                require(mode in (1, 2) and off+size <= len(self.store), 'fixture interval')
                block = memoryview(self.store)[off:off+size]
                buf = self.view(addr, size)
                if mode == 1:
                    buf[:] = block
                else:
                    block[:] = buf
        self.flags = {}

    def project(self, mode, position, count, *, dispatch=False, key=1):
        self.reg.update(rcx=mode, rdx=key, r8=count, r9=position)
        self.put(STACK+0x28, PAIR if self.kind == NVME else DATA)
        self.put(STACK+0x30, DATA)
        self.run(0x1c344 if dispatch else OUTER[self.kind])
        require(self.reg['rsp'] == STACK, 'return stack')
        return self.reg['rax'] & 65535


def oracle(kind, size, group, mode, position, count):
    """Partition by intersecting a byte interval with each touched block."""
    primary, scratch = (PAIR, BOUNCE) if kind == NVME else (DATA, TEMP)
    if size == 512 or (kind == AHCI and group == 5):
        return [('request', mode, count, position, primary)]
    start, stop = position*512, (position+count)*512
    out = []
    for b in range(start//size, (stop+size-1)//size):
        lo, hi = max(b*size, start), min((b+1)*size, stop)
        if hi-lo == size:
            if out and out[-1][0] == 'request' and out[-1][-1] != scratch:
                _, _, prev, at, token = out[-1]
                out[-1] = ('request', mode, prev+1, at, token)
            else:
                out.append(('request', mode, 1, b, primary+lo-start))
        else:
            out.append(('request', 1, 1, b, scratch))
            src, dst = TEMP+lo%size, DATA+lo-start
            if mode == 2:
                src, dst = dst, src
            out.append(('copy', dst, src, hi-lo))
            if mode == 2:
                out.append(('request', 2, 1, b, scratch))
    return out


def splits(rows):
    counts = Counter()
    for kind, size, group in BLOCKS + ((AHCI, 2048, 5),):
        for mode, offset, n in product((1, 2), range(size//512), range(1, 127)):
            position = 0x5800+offset
            expected = oracle(kind, size, group, mode, position, n)

            def trial(failures, events, result, attempts):
                t = Trace(rows, kind, size, group, failures)
                status = t.project(mode, position, n, dispatch=True)
                require((status, t.events, t.attempts) == (result, events, attempts),
                        f'trace mismatch {kind} {size} {group} {mode} {offset} {n} {failures}')

            trial({}, expected, 0, 1)
            counts['success'] += 1
            counts['events_on_success'] += len(expected)
            if n not in (1, 8, 9, 16, 17, 125, 126):
                continue
            for i, e in enumerate(expected):
                if e[0] != 'request':
                    continue
                prefix = expected[:i+1]
                trial({i: 0x10000}, expected, 0, 1)
                trial({i: 7}, prefix+expected, 0, 2)
                trial({i: 7, 2*i+1: 0x10008}, prefix*2, 8, 2)
                counts['upper_only'] += 1
                counts['retry_success'] += 1
                counts['retry_failure'] += 1
    for kind in (AHCI, NVME):
        for key, state, expected in ((0, 0, 7 if kind == NVME else 0xaa),
                                     (23, 0, 7 if kind == NVME else 0xaa),
                                     (1, 2, 0xaa if kind == NVME else 10)):
            t = Trace(rows, kind, 512, 1)
            t.put(T+0x38, state, 1)
            require(t.project(1, 1, 1, key=key) == expected and not t.events, 'inner guard')
            counts['direct_guard'] += 1
    for cell in (T+0x50, OBJECT+0xa0):
        t = Trace(rows, NVME, 4096, 8)
        t.put(cell, 0)
        require(t.project(1, 1, 1) == 0xe0 and not t.events, 'NVMe missing object or scratch')
        counts['direct_guard'] += 1
    counts['cases'] = sum(v for k, v in counts.items() if k != 'events_on_success')
    return dict(counts)


def positions(rows, cursor, count):
    # Evaluate the independent payload and header calculations with stable inputs.
    c = Cells(rows)
    c.reg.update(rax=S, r15=0, rcx=CONTEXT, rbx=0)
    c.put(T+0x28, cursor)
    c.put(STACK+0x70, count, 2)
    c.put(CONTEXT+0x150, 0x17000)
    c.put(T+0x50, OBJECT)
    c.put(OBJECT+0x88, CONTEXT)
    c.run(0x24f61, (0x24f97,))
    c.reg['rax'] = CONTEXT
    c.run(0x25068, (0x2507a,))
    c.reg['rcx'] = T
    c.run(0x2518d, (0x251c3,))
    return c.reg['r9'], c.reg['r8'], c.get(0x17008, 4), c.get(0x1700c, 4)


def readback(rows, header):
    c = Cells(rows)
    c.data[0x16000:0x18000] = header
    c.reg['rax'] = 0x16000
    c.run(0x20f89, (0x20f9a,))
    return c.reg['rbx'], c.reg['rdi']


def composition(rows):
    # The read buffer covers 16 sectors. Only synthetic bytes are transferred.
    counts = Counter()
    for n in range(65536):
        pos, units, field, length = positions(rows, 0x5800, n)
        want = 0x5800+n if n <= 0x800 else 0x5800
        require((pos, units, field, length) == (want, n, want, n*512), 'output fields')
        header = bytearray(8192)
        pack_into('<II', header, 520, field, length)
        require(readback(rows, header) == (want, n % 128), 'input truncation')
        counts['word_values'] += 1
    original = bytes(range(251))*34
    for kind, size, group in BLOCKS:
        store = bytearray(0x6100*512)
        for cursor, n in product((0, 0x57ff, 0x5800, 0x5801, 0x5fff, 0x6000, (1 << 64)-1),
                                 (1, 2, 7, 8, 9, 16, 17, 125, 126)):
            loc, units, field, length = positions(rows, cursor, n)
            want = (cursor+n) % (1 << 64)
            if not 0x5800 <= want <= 0x6000:
                want = 0x5800
            require((loc, units, field, length) == (want, n, want, n*512), 'cursor boundary')
            start, payload_at = 0x5000*512, loc*512
            store[start:start+8192] = original[:8192]
            store[payload_at:payload_at+length] = bytes(length)
            payload = (bytes(range(253))*256)[:length]
            header = bytearray(512)
            pack_into('<II', header, 8, field, length)

            def transfer(mode, at, size_in_units, buf):
                t = Trace(rows, kind, size, group, store=store, payload=buf)
                require(t.project(mode, at, size_in_units, dispatch=True) == 0, 'fixture status')

            transfer(2, loc, units, payload)
            transfer(2, 0x5001, 1, header)
            require(store[start:start+8192] == original[:512]+header+original[1024:8192]
                    and store[payload_at:payload_at+length] == payload, 'store projection')
            window = bytearray(8192)
            transfer(1, 0x5000, 16, window)
            read_pos, read_n = readback(rows, window)
            require((read_pos, read_n) == (loc, n), 'read fields')
            result = bytearray(length)
            transfer(1, read_pos, read_n, result)
            require(result == payload, 'payload reconstruction')
            counts['synthetic_transfers'] += 4
            counts['composed_cases'] += 1
    return dict(counts)
