// Load only the reviewed REA sources staged by verify_stage57_rea_layout.py.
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
const {scanFirmwareVolumes} = await import('./src/uefi/FirmwareVolume.ts');
const {readFfsHeader} = await import('./src/uefi/FfsFile.ts');
const {walkSections} = await import('./src/uefi/FfsSections.ts');
const {formatGuidLittleEndian, guidBytesLittleEndian} = await import('./src/uefi/UefiGuid.ts');
hooks.deregister();

const hash = b => createHash('sha256').update(b).digest('hex');
const c = JSON.parse(readFileSync('checks.json', 'utf8'));
const buffer = readFileSync('decoded-main.bin');
const result = scanFirmwareVolumes({buffer, start:0, end:buffer.length, origin:0}, 512);
const files = [];
for (const {header:h} of result.volumes) {
  if (h.fileSystem === 'unsupported') continue;
  assert(h.checksumValid);
  const r = {buffer, start:h.localBase, end:h.localBase+h.declaredLength, origin:h.absoluteBase};
  for (let p=h.firstFileLocal; p<r.end;) {
    const row = readFfsHeader(r, p, h);
    if (row.kind !== 'file') break;
    assert(row.nextLocal>p);
    if (row.header.nameGuid === c.parent.guid) files.push(row.header);
    p = row.nextLocal;
  }
}
assert.equal(files.length, 1, 'parent GUID');
const [file] = files;
const at = file.absoluteBase;
assert(file.headerChecksumValid && file.body && at === c.parent.offset &&
  file.observedLength === c.parent.length && file.typeCode === c.parent.type &&
  hash(buffer.subarray(at, at+file.observedLength)) === c.parent.sha256, 'parent span');
const {start, end} = file.body;
const {sections} = walkSections({buffer, start, end, origin:start});
assert.equal(sections.length, 1);
const [section] = sections;
assert(section.typeCode === 0x19 && !section.truncated && !section.malformed &&
  section.absoluteBase === start && start+section.observedLength === end, 'RAW section');

let cursor = start+section.headerLength;
const parts = [];
function take(type) {
  const expected = c.parts[parts.length];
  assert(cursor+4 <= end);
  const size = buffer.readUIntLE(cursor, 3);
  assert(size >= 4 && cursor+size <= end && buffer[cursor+3] === type, 'package bounds');
  const bytes = buffer.subarray(cursor, cursor+size);
  assert(expected.offset === cursor && expected.length === size && type === expected.type &&
    hash(bytes) === expected.sha256, 'package identity');
  parts.push(bytes);
  cursor += size;
}
take(0xe0);
take(6);
const gap = cursor;
assert(buffer.subarray(cursor, cursor+7).equals(Buffer.from('$HIDF!\x01')));
cursor += 11;
for (const name of ['PackageImport', 'PackageImportImages']) {
  const z = buffer.indexOf(0, cursor);
  assert(z >= cursor && z < end && buffer.toString('latin1', cursor, z) === name);
  cursor = z+1;
}
const gapBytes = cursor-gap;
const ids = {};
while (cursor < end) {
  take(4);
  const pkg = parts.at(-1);
  const lang = pkg.toString('latin1', 46, pkg.indexOf(0, 46));
  let i = pkg.readUInt32LE(8), id = 1;
  const defined = [];
  while (i < pkg.length && pkg[i] !== 0) {
    const op = pkg[i++];
    if (op === 0x21) {
      id += pkg.readUInt16LE(i);
      i += 2;
    } else {
      assert.equal(op, 0x14);
      defined.push(id++);
      while (pkg.readUInt16LE(i) !== 0) i += 2;
      i += 2;
    }
  }
  assert(i+1 === pkg.length && id === 34 && !Object.hasOwn(ids, lang));
  ids[lang] = defined;
}
assert.equal(parts.length, c.parts.length);
assert.deepEqual(ids, c.ids, 'string positions');
assert.equal(parts[0].length+4, c.layout_buffer_length, 'layout buffer');
const driver = c.layout['PE:decoded-main:87b26c'];
const layoutGuid = driver.guids.find(([, a])=>a === 0x1910)[0];
const listGuid = driver.guids.find(([, a])=>a === 0x1a20)[0];
const probes = [c.parent.guid, layoutGuid, listGuid].map(guidBytesLittleEndian);
const hits = probes.map(()=>[]);
const tables = new Map([...Object.entries(c.layout), ['PE:decoded-main:e06440', c.raid]]);
const streams = new Map([['decoded-main',buffer]]);
let windows = 0, raid = 0, references = 0, images = 0, listHash;
for (const m of JSON.parse(readFileSync('pe.json', 'utf8'))) {
  if (!streams.has(m.stream)) streams.set(m.stream,readFileSync(m.stream+'.bin'));
  const bytes = streams.get(m.stream).subarray(m.offset, m.offset+m.length);
  assert.equal(hash(bytes), m.sha256);
  const id = 'PE:'+m.stream+':'+m.offset.toString(16);
  images++;
  for (const [i, sig] of probes.entries()) {
    for (let p=bytes.indexOf(sig); p>=0; p=bytes.indexOf(sig, p+1)) hits[i].push([id,p]);
  }
  const review = tables.get(id);
  if (!review) continue;
  assert.equal(m.sha256, review.sha256, 'module hash');
  const image = readPeImage(bytes);
  const declared = peDeclaredFileMappings(image);
  const span = (rva, n, exec=false) => {
    assert(n > 0 && rva >= 0 && rva+n <= bytes.length);
    for (const maps of exec ? [declared,image.executable_mappings] : [declared]) {
      const pos = resolve(maps, image.image_base+BigInt(rva), n, image.zero_fills);
      assert(pos.ok && pos.value === rva, 'declared mapping');
    }
    return bytes.subarray(rva,rva+n);
  };
  for (const row of review.ranges) {
    const [a,b] = row.rva;
    assert(a === row.pe_offset && hash(span(a,b-a,true)) === row.sha256, 'window span');
    if (review === c.raid) raid++;
    else windows++;
  }
  for (const r of review.data ?? [])
    assert.equal(hash(span(r.rva, r.length)), r.sha256, 'RAID data');
  for (const [guid, a, sites] of review.guids ?? []) {
    assert.equal(formatGuidLittleEndian(span(a,16),0), guid, 'GUID value');
    for (const p of sites) {
      assert.equal(p+7+span(p,7,true).readInt32LE(3), a, 'GUID LEA');
      references++;
    }
  }
  if (review === driver) {
    const tail = span(0x1a88,4);
    assert.equal(tail.readUInt32LE(), 0xdf000004);
    const body = Buffer.concat([...parts.slice(1),tail]);
    const header = Buffer.alloc(20);
    span(0x1a20,16).copy(header);
    header.writeUInt32LE(body.length+20,16);
    assert.equal(body.length+20, c.list_length, 'list size');
    listHash = hash(Buffer.concat([header,body]));
    assert.equal(listHash, c.list_sha256, 'list digest');
  }
  tables.delete(id);
}
assert.equal(tables.size,0);
assert.equal(images,489);
const driverId = 'PE:decoded-main:87b26c';
assert.deepEqual(hits, [[[driverId,0x1a10]], [[driverId,0x1910],
  ['PE:decoded-main:87d168',0x36de8],['PE:decoded-main:8c8be4',0x38440]], [[driverId,0x1a20]]],
  'literal scope');
console.log(JSON.stringify({images, literal_hits:hits, guid_sites:references, layout_windows:windows,
  raid_windows:raid, marker_bytes:gapBytes, raw_end:cursor, assembled_sha256:listHash}));
