#!/usr/bin/env python3
"""Allowlisted fan/EC diagnostic string evidence only; no device I/O or control."""
import argparse, hashlib, json, pathlib, re, subprocess


def sha(b):
    return hashlib.sha256(b).hexdigest()


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('inventory', type=pathlib.Path)
    parser.add_argument('--llvm-library', type=pathlib.Path)
    args = parser.parse_args()
    root = args.inventory
    raw = (root/'pe.json').read_bytes()
    require(sha(raw) == 'e8ff8bb588a9502713d3802ce3b1802d238d890d65becda73ee31f2c02f52546', 'unexpected PE inventory')
    images = json.loads(raw)
    terms = ('ECFanRPM', 'FanSpeed', 'Fan RPM', 'FanRpm', 'Fan Speed', 'Tachometer', 'Embedded Controller', 'EC Firmware', 'EC Version', 'ECFirmware', 'FanTable', 'FanControl', 'FAN_%d_SPEED', 'CPU_FAN_%d_SPEED', 'Number of Fans:', 'Fan %d: %d RPM', 'FAN SPEED CHART (rpm/reads)')
    hits = []
    for image in images:
        h = image['sha256']
        b = (root/'local-only'/'pe'/(h+'.efi')).read_bytes()
        require(len(b) == image['length'] and sha(b) == h, 'unexpected PE')
        found = []
        for term in terms:
            for enc in ('ascii', 'utf-16le'):
                pat = term.encode(enc)
                offsets = [m.start() for m in re.finditer(re.escape(pat), b, re.I)]
                if offsets:
                    found.append(dict(term=term, encoding=enc, file_offsets=offsets))
        if found:
            hits.append(dict(name=image['name'], sha256=h, matches=found))
    h = '04dfac7b59b3e1b8a4c3a5ba64aa0e3b961aa588274b57329925da8ea96583b3'
    path = root/'local-only'/'pe'/(h+'.efi')
    b = path.read_bytes()
    # Confirm the chart-label reference by direct instruction decoding and two disassemblers.
    p = 0x255da
    require(b[p:p+3] == bytes.fromhex('488d0d'), 'unexpected LEA')
    target = p+7+int.from_bytes(b[p+3:p+7], 'little', signed=True)
    require(target == 0xdaa72 and b[target:target+64].startswith('FAN SPEED CHART (rpm/reads)'.encode('utf-16le')), 'wrong target')
    for tool, flags in [('objdump', ['-d', '-w', '-Mintel']), ('llvm-objdump', ['-d', '--x86-asm-syntax=intel'])]:
        if tool == 'llvm-objdump' and args.llvm_library:
            from setup_code_xrefs import LengthChecker
            checker = LengthChecker(args.llvm_library.resolve(strict=True))
            decoded = checker.decode_window(0x8664, b[p:p+7], p)
            require(list(decoded) == [p] and decoded[p][0] == b[p:p+7]
                    and decoded[p][1].split()[0] in ('lea', 'leaq'), 'LLVM chart LEA mismatch')
            continue
        s = subprocess.run([tool, *flags, '--start-address=0x255da', '--stop-address=0x255e1', str(path)], capture_output=True, text=True, check=True, timeout=10).stdout.lower()
        require(re.search(r'\b255da:\s+48 8d 0d 91 54 0b 00\s+lea\b', s), 'disassembly mismatch')
    print(json.dumps(dict(images_scanned=len(images), matching_images=hits, chart_reference=dict(image_sha256=h, instruction_rva=p, target_rva=target, target_label='FAN SPEED CHART (rpm/reads)', engines_agree=2), scope='Static text matches and one UI label reference; not a measured RPM path, hardware protocol or evidence of support for this board'), indent=2))


if __name__ == '__main__':
    main()
