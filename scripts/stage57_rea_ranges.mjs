// Local-only input files staged by verify_stage57_rea_ranges.py. No PE execution.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { registerHooks, stripTypeScriptTypes } from 'node:module';
import { strict as assert } from 'node:assert';

const root = new URL('./src/', import.meta.url).href;
const hooks = registerHooks({
  resolve(name, context, next) {
    if (name === 'node:buffer' || name === 'node:crypto') return next(name, context);
    const url = new URL(name.replace(/\.js$/, '.ts'), context.parentURL);
    assert(url.href.startsWith(root) && url.href.endsWith('.ts'));
    return {url:url.href, shortCircuit:true};
  },
  load(url, context, next) {
    if (process.argv[2] === 'native' || !url.startsWith(root)) return next(url, context);
    return {shortCircuit:true, format:'module',
      source:stripTypeScriptTypes(readFileSync(new URL(url), 'utf8'), {mode:'transform'})};
  },
});
const {readPeImage, peDeclaredFileMappings} = await import('./src/domain/native/peImage.ts');
const {resolveMappedFileOffset: resolve} = await import('./src/domain/virtualFileMapping.ts');
hooks.deregister();

const read = file => JSON.parse(readFileSync(file, 'utf8'));
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const checks = read('checks.json');
const streams = new Map();
const totals = {images:0, executable_sections:0, executable_content_bytes:0,
  nonidentity_sections:0, raw_tails:0, raw_tail_bytes:0, entries:0, targets:0,
  rip_relative:0, ia32_preferred_va_operand:0, raid_windows:0};
const evidence = createHash('sha256');
for (const mod of read('pe.json')) {
  const id = mod.stream;
  if (!streams.has(id)) streams.set(id, readFileSync(id + '.bin'));
  const bytes = streams.get(id).subarray(mod.offset, mod.offset + mod.length);
  assert.equal(hash(bytes), mod.sha256);
  const image = readPeImage(bytes);
  const declared = peDeclaredFileMappings(image);
  assert.equal(image.image_base, BigInt(mod.image_base));
  const va = rva => image.image_base + BigInt(rva);
  const span = (rva, size, file, executable) => {
    assert(size > 0 && file >= 0 && file + size <= bytes.length);
    for (const mappings of executable ? [declared, image.executable_mappings] : [declared]) {
      const result = resolve(mappings, va(rva), size, image.zero_fills);
      assert(result.ok && result.value === file, 'REA span mismatch at ' + mod.name + ' ' + rva);
    }
    const data = bytes.subarray(file, file + size);
    evidence.update(JSON.stringify([mod.sha256, rva, file, size, hash(data)]) + '\n');
    return data;
  };
  totals.images++;
  for (const s of mod.sections.filter(s => s.executable)) {
    const used = Math.min(s.virtual_size || s.raw_size, s.raw_size);
    span(s.rva, used, s.file_offset, true);
    totals.executable_sections++;
    totals.executable_content_bytes += used;
    if (s.rva !== s.file_offset) totals.nonidentity_sections++;
    const tail = s.raw_size - used;
    if (tail) {
      const at = va(s.rva + used);
      const raw = resolve(image.mappings, at, tail, image.zero_fills);
      assert(raw.ok && raw.value === s.file_offset + used);
      for (const maps of [declared, image.executable_mappings]) {
        const data = resolve(maps, at, tail, image.zero_fills);
        assert(!data.ok && data.error.reason === 'unmapped');
      }
      totals.raw_tails++;
      totals.raw_tail_bytes += tail;
    }
  }
  span(mod.entry_rva, 1, mod.entry_file_offset, true);
  totals.entries++;
  const {targets, windows} = checks[mod.sha256];
  for (const row of targets) {
    span(row.rva, row.length, row.pe_offset, row.executable_section);
    totals.targets++;
    for (const [pc, end, kind, file] of row.instructions) {
      const ins = span(pc, end-pc, file, true);
      const wanted = Buffer.alloc(4);
      if (kind === 'rip_relative') {
        assert.equal(image.pe_machine, 0x8664);
        wanted.writeInt32LE(row.rva - end);
      } else {
        assert.equal(image.pe_machine, 0x14c);
        assert.equal(kind, 'ia32_preferred_va_operand');
        wanted.writeUInt32LE(Number(va(row.rva)));
      }
      // This is a byte witness inside an already decoded instruction.
      // It alone cannot identify the operand or the purpose of the reference.
      assert(ins.includes(wanted), 'missing reference bytes ' + row.id + ' ' + pc);
      totals[kind]++;
    }
  }
  for (const row of windows) {
    const [lo, hi] = row.rva;
    assert.equal(hash(span(lo, hi-lo, row.pe_offset, true)), row.sha256);
    totals.raid_windows++;
  }
}
console.log(JSON.stringify({...totals, ordered_span_sha256:evidence.digest('hex')}));
