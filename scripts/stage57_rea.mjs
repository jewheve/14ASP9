// Driver for hash-checked REA sources staged in isolation by verify_stage57_rea.py.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { registerHooks, stripTypeScriptTypes } from 'node:module';
import { deepStrictEqual as same, ok } from 'node:assert/strict';
import { inflateSync } from 'node:zlib';

const mode = process.argv[2];
const root = new URL('./src/', import.meta.url).href;
const hooks = registerHooks({
  resolve(specifier, context, next) {
    if (specifier === 'node:buffer' || specifier === 'node:crypto') return next(specifier, context);
    const url = new URL(specifier.replace(/\.js$/, '.ts'), context.parentURL);
    ok(url.href.startsWith(root) && url.href.endsWith('.ts'), 'unexpected REA dependency');
    return { url: url.href, shortCircuit: true };
  },
  load(url, context, next) {
    if (mode === 'native' || !url.startsWith(root)) return next(url, context);
    const source = stripTypeScriptTypes(readFileSync(new URL(url), 'utf8'), { mode: 'transform' });
    return { format: 'module', shortCircuit: true, source };
  },
});
const { scanUefiImage } = await import('./src/uefi/UefiImageScan.ts');
const { scanFirmwareVolumes } = await import('./src/uefi/FirmwareVolume.ts');
const { readFfsHeader, checkFfsFileIntegrity } = await import('./src/uefi/FfsFile.ts');
const { walkSections } = await import('./src/uefi/FfsSections.ts');
const { readPeImage, readPeImageFromReader } = await import('./src/domain/native/peImage.ts');
hooks.deregister();
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const json = name => JSON.parse(readFileSync(name + '.json', 'utf8'));
const ffs = json('ffs'), images = json('pe'), cache = json('cache');
const inputs = new Map();
function stream(id) {
  if (!inputs.has(id)) inputs.set(id, readFileSync(id + '.bin'));
  return inputs.get(id);
}
const decode = async ({format, payload, maxOutputBytes}) => {
  const id = cache[digest(payload)];
  if (!id || !['zlib', 'lzma'].includes(format))
    return {ok:false, reason:'decoder', message:'outside pinned streams'};
  const bytes = format === 'zlib' ? inflateSync(payload, {maxOutputLength:maxOutputBytes}) : stream(id);
  ok(bytes.length <= maxOutputBytes);
  same(bytes, stream(id));
  return {ok:true, outcome:{bytes, consumedBytes:payload.length,
    decoderVersion:format === 'zlib' ? process.versions.zlib : 'checked-python-lzma'}};
};

const limits = { maxDepth: 5, maxFiles: 20000, maxVolumes: 512 };
const byHash = new Map(images.map(i => [i.sha256, i]));
same(byHash.size, images.length);
const names = [...new Set(['FD', ...Object.values(cache)])];
const ids = new Map(names.map(id => [digest(stream(id)), id]));
same(ids.size, names.length);
const key = (id, offset, length, guid, type, hash) =>
  JSON.stringify([id, offset, length, guid, type, hash]);
const keys = ffs.map(i => key(i.stream, i.offset, i.length, i.guid, i.type, i.sha256));
const ordered = xs => [...xs].sort();
same(new Set(keys).size, keys.length);
const group = values => {
  const counts = {};
  for (const v of values) counts[v] = (counts[v] ?? 0) + 1;
  return counts;
};

// Explicit FFS cursor. Compare full identity, including the decoded stream,
// so overlapping offsets and duplicate file GUIDs cannot alias.
function walk(id) {
  const buffer = stream(id);
  const found = scanFirmwareVolumes({buffer, start:0, end:buffer.length, origin:0}, 512);
  const files = [], integrity = [];
  let sections = 0;
  const unsupported = [];
  for (const {header:h} of found.volumes) {
    const r = {buffer, start:h.localBase, end:h.localBase+h.declaredLength, origin:h.absoluteBase};
    ok(h.checksumValid && r.end <= buffer.length);
    if (h.fileSystem === 'unsupported') {
      const parent = ffs.filter(f=>f.stream === id && f.offset <= r.start && r.start < f.offset+f.length);
      same(parent.length, 1);
      unsupported.push({offset:r.start, declared:h.declaredLength, guid:h.fileSystemGuid,
        parent_offset:parent[0].offset, parent_length:parent[0].length,
        fits_parent:r.end <= parent[0].offset + parent[0].length});
      continue;
    }
    let offset = h.firstFileLocal;
    while (offset < r.end) {
      const row = readFfsHeader(r, offset, h);
      if (row.kind !== 'file') break;
      const f = row.header;
      ok(row.nextLocal > offset && f.headerChecksumValid);
      const bytes = buffer.subarray(offset, offset + f.observedLength);
      files.push(key(id, f.absoluteBase, f.observedLength, f.nameGuid, f.typeCode, digest(bytes)));
      integrity.push(checkFfsFileIntegrity(r, f).verdict);
      if (f.body && ![1, 0xf0].includes(f.typeCode)) {
        sections += walkSections({...r, start:f.body.start, end:f.body.end,
          origin:f.body.start}).sections.length;
      }
      offset = row.nextLocal;
    }
  }
  same(ordered(files), ordered(ffs.flatMap((f,i) => f.stream === id ? [keys[i]] : [])));
  same(unsupported.map(v=>[v.offset,v.declared,v.fits_parent]),
       id === 'decoded-main' ? [[0x115bac8, 65536, false]] : []);
  return {detected:found.volumes.length, unsupported, files:files.length, sections, integrity:group(integrity)};
}

const cursors = Object.fromEntries([...new Set(ffs.map(f=>f.stream))].map(id => [id, walk(id)]));
const matched = new Set();
const scans = {};
const recursiveFiles = [];
for (const id of ['FD', 'decoded-main', 'amd-pei']) {
  const s = await scanUefiImage(stream(id), limits, decode);
  const decoded = new Map([...s.decodedStreams].map(([key, value])=>
    [key, ids.get(digest(value.bytes))]));
  const owner = source => {
    if (source === null) return id;
    const name = decoded.get(source);
    ok(name, 'unknown nested stream');
    return name;
  };
  const files = s.volumes.flatMap(v => v.ffs_files);
  const rows = files.map(f=>key(owner(f.source_stream),f.offset,f.length,f.guid,f.type_code,f.sha256));
  if (id !== 'FD') recursiveFiles.push(...rows);
  else same(ordered(rows.filter(x=>JSON.parse(x)[0]==='decoded-main')),
            ordered(ffs.flatMap((f,i) => f.stream === 'decoded-main' ? [keys[i]] : [])));
  const hits = [];
  for (const payload of s.payloads.values()) {
    const i = byHash.get(digest(payload.bytes));
    if (!i) continue;
    same([owner(payload.sourceStream), payload.range.offset, payload.range.length],
         [i.stream, i.offset, i.length]);
    hits.push(i.sha256);
    if (id !== 'FD') matched.add(i.sha256);
  }
  same(ordered(hits),ordered(images.filter(i => (i.stream === 'decoded-main') ===
      (id !== 'amd-pei')).map(i => i.sha256)));
  scans[id] = {sha256:digest(stream(id)), coverage:s.coverage, volumes:s.volumes.length,
    files:files.length, decoded_streams:s.decodedStreams.size, pe_matches:hits.length,
    omissions:group(s.omissions.map(o=>o.kind)), psp_tables:s.pspTables.length};
}
same(ordered(recursiveFiles), ordered(keys));
same(ordered(matched), ordered(byHash.keys()));

// Compare the entire REA mapping in both I/O modes. Then compare the declared
// offsets, sizes and executable bit with the independent repository inventory.
let reads = 0, sections = 0, entries = 0;
const modules = [];
for (const i of images) {
  const bytes = stream(i.stream).subarray(i.offset, i.offset + i.length);
  same(digest(bytes), i.sha256);
  const image = readPeImage(bytes);
  const prior = reads;
  const reader = await readPeImageFromReader({
    size: bytes.length, prefix: bytes.subarray(0,64),
    readRange: async (offset, length) => {
      ok(offset >= 0 && length > 0 && offset + length <= bytes.length);
      reads++;
      return bytes.subarray(offset,offset + length);
    }
  });
  ok(reads > prior);
  same(reader, image);
  same([image.pe_machine, image.image_base], [i.machine, BigInt(i.image_base)]);
  const rows = image.sections.map(s => ({
    name:s.name, rva:s.virtual_address, virtual_size:s.virtual_size, file_offset:s.raw_offset,
    raw_size:s.raw_size, executable:!!(s.characteristics & 0x20000000),
  }));
  same(rows, i.sections);
  sections += rows.length;
  const entry = bytes.readUInt32LE(image.pe_optional_header_file_offset + 16);
  same(entry, i.entry_rva);
  if (entry) {
    const section = rows.filter(s=>s.executable && s.rva <= entry && entry < s.rva+s.raw_size);
    same(section.length,1);
    same(section[0].file_offset + entry - section[0].rva, i.entry_file_offset);
    entries++;
  } else same(i.entry_file_offset, null);
  modules.push({sha256:i.sha256, sections:rows.length, anomalies:image.pe_header_anomalies.length});
}
console.log(JSON.stringify({node:process.version, limits, scans, cursors, ffs_matches:keys.length,
  unique_pe_matches:matched.size, pe_sections:sections, nonzero_entries:entries, range_reads:reads,
  pe_machines:group(images.map(i=>i.machine)), header_anomalies:modules.filter(m=>m.anomalies),
  module_summary_sha256:digest(JSON.stringify(modules))}));
