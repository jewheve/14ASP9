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
const {formatGuidLittleEndian, guidBytesLittleEndian} = await import("./src/uefi/UefiGuid.ts");
hooks.deregister();

// The structural IFR walk here is independent of Python's scope stack.
// All GUID conversions and declared mappings use the checked upstream sources.
const read = name => JSON.parse(readFileSync(name, 'utf8'));
const hash = b => createHash('sha256').update(b).digest('hex');
const {used, containers, packages, records, raid, windows} = read('hii.json');
const main = readFileSync('decoded-main.bin');
const inventory = new Map(read('pe.json').map(m => [m.sha256, m]));
const readers = new Map(), seen = new Set(), guids = new Set();
const digest = createHash('sha256');
const counts = {containers:0, packages:0, nonidentity_packages:0, form_packages:0,
  opcodes:0, formsets:0, forms:0, varstores:0, questions:0, conditions:0,
  question_condition_links:0, guid_occurrences:0, raid_windows:0};
const questions = new Map([[5,'OneOf'], [6,'CheckBox'], [7,'Numeric'], [8,'Password'],
  [12,'Action'], [15,'Ref'], [26,'Date'], [27,'Time'], [28,'String'], [35,'OrderedList']]);
const conditions = new Map([[10,'SuppressIf'], [16,'NoSubmitIf'], [17,'InconsistentIf'],
  [25,'GrayOutIf'], [30,'DisableIf'], [99,'WarningIf']]);

function reader(key) {
  if (readers.has(key)) return readers.get(key);
  const m = inventory.get(used[key]);
  assert.equal(key, 'PE:decoded-main:' + m.offset.toString(16));
  const pe = main.subarray(m.offset, m.offset+m.length);
  assert.equal(hash(pe), m.sha256);
  const image = readPeImage(pe);
  const declared = peDeclaredFileMappings(image);
  function span(rva, file, length, exec=false) {
    assert(length > 0 && file >= 0 && file+length <= pe.length);
    for (const maps of exec ? [declared, image.executable_mappings] : [declared]) {
      const found = resolve(maps, image.image_base + BigInt(rva), length, image.zero_fills);
      assert(found.ok && found.value === file, 'HII mapping');
    }
    const slice = pe.subarray(file, file+length);
    digest.update(JSON.stringify([key, rva, file, length, hash(slice)])+'\n');
    return slice;
  }
  readers.set(key, span);
  return span;
}

function guid(raw, offset, expected) {
  const actual = formatGuidLittleEndian(raw, offset);
  assert(actual !== null && actual === expected, 'GUID identity');
  assert(guidBytesLittleEndian(expected).equals(raw.subarray(offset, offset+16)), 'GUID encoding');
  guids.add(actual);
  counts.guid_occurrences++;
}

function walk(pkg, span) {
  const stack = [], formsets = [];
  let pos = 4, index = 0;
  const parent = kind => stack.findLast(e => e.kind === kind)?.id ?? null;
  while (pos < pkg.length) {
    const at = pkg.offset + pos;
    const head = span(pkg.rva+pos, pkg.pe_offset+pos, 2);
    const op = head[0], length = head[1]&127, scoped = Boolean(head[1]&128);
    assert(length >= 2 && pos+length <= pkg.length, 'IFR extent');
    // Python records END after removing the closing scope.
    assert.deepEqual([at,op,length,scoped,stack.length - Number(op === 41)], pkg.walk[index++], 'IFR walk');
    const raw = span(pkg.rva+pos, pkg.pe_offset+pos, length);
    const word = i => raw.readUInt16LE(i);
    const item = records[at];
    let kind;
    if (op === 14) kind = 'formsets';
    if (op === 1 || op === 93) kind = 'forms';
    if (op >= 36 && op <= 38) kind = 'varstores';
    if (questions.has(op)) kind = 'questions';
    if (conditions.has(op)) kind = 'conditions';
    if (kind) {
      assert(item && item.package === pkg.id && item.length === length && item.offset === at, 'IFR join');
      const prefix = {formsets:'FS', forms:'F', varstores:'VS', questions:'Q', conditions:'C'}[kind];
      assert.equal(item.id, prefix+':decoded-main:'+at.toString(16), 'record identity');
      assert(!seen.has(at), 'duplicate record');
      seen.add(at);
      counts[kind]++;
      const scopes = stack.filter(e => e.kind === 'conditions').map(e => e.id);
      assert.deepEqual(item.conditions, scopes, 'condition chain');
      if (kind !== 'formsets') assert.equal(item.formset, parent('formsets'), 'FormSet scope');
      if (kind === 'questions' || kind === 'conditions') assert.equal(item.form, parent('forms'), 'form scope');
      if (kind === 'formsets') {
        formsets.push(item.id);
        guid(raw, 2, item.guid);
        assert.equal(length, 23+16*(raw[22]&3));
        assert.equal(item.class_guids.length, raw[22]&3);
        item.class_guids.forEach((g,i) => guid(raw, 23+i*16, g));
      } else if (kind === 'forms') {
        assert.equal(word(2), item.form_id);
      } else if (kind === 'varstores') {
        guid(raw, op === 36 ? 2 : 4, item.guid);
        assert.equal(word(op === 36 ? 18 : 2), item.varstore_id);
        assert.equal(item.kind, ['buffer','name_value','efi_buffer'][op-36]);
        if (op !== 37) assert.equal(word(op === 36 ? 20 : 24), item.size);
      } else if (kind === 'questions') {
        assert.deepEqual([questions.get(op),word(2),word(4),word(6),word(8),word(10),raw[12]],
          [item.kind,item.prompt_id,item.help_id,item.question_id,item.varstore_id,item.varstore_info,
           item.question_flags], 'question header');
        counts.question_condition_links += scopes.length;
      } else {
        assert.equal(conditions.get(op), item.kind);
        assert.equal(item.question, parent('questions'), 'question scope');
        assert(scoped);
      }
    } else assert(!item, 'unrecognized record');
    if (op === 41) {
      assert(!scoped && length === 2 && stack.length);
      const top = stack.pop();
      if (top.kind === 'conditions') assert.equal(top.end, at+length, 'condition end');
    } else if (scoped) stack.push({kind, id:item?.id, end:item?.body_end});
    pos += length;
    counts.opcodes++;
  }
  assert.equal(stack.length, 0);
  assert.equal(index, pkg.walk.length);
  assert.deepEqual(formsets, pkg.formsets);
  counts.form_packages++;
}

for (const c of containers) {
  const span = reader(c.module);
  const data = span(c.rva, c.pe_offset, c.length);
  assert.equal(hash(data), c.sha256, 'container digest');
  let pos = c.kind === 'pe_hii_package_list' ? 20 : 4;
  if (pos === 20) guid(data, 0, c.list_guid);
  else assert.equal(c.kind, 'generated_length_prefixed_array');
  assert.equal(data.readUInt32LE(pos-4), c.length, 'container length');
  for (const id of c.packages) {
    const p = packages[id];
    assert(p.offset === c.offset+pos && p.rva === c.rva+pos && p.pe_offset === c.pe_offset+pos,
           'package position');
    const raw = span(p.rva, p.pe_offset, p.length);
    assert.equal(hash(raw), p.sha256, 'package digest');
    assert.equal(raw.readUIntLE(0,3), p.length);
    assert.equal(raw[3], {forms:2, strings:4, images:6, end:223}[p.type]);
    if (p.rva !== p.pe_offset) counts.nonidentity_packages++;
    if (p.type === 'forms') walk(p, span);
    counts.packages++;
    pos += p.length;
  }
  assert.equal(pos, c.length);
  counts.containers++;
}
assert.equal(seen.size, Object.keys(records).length);
assert.equal(counts.packages, Object.keys(packages).length);
for (const w of windows) {
  const [lo, hi] = w.rva;
  assert.equal(hash(reader(raid)(lo,w.pe_offset,hi-lo,true)), w.sha256, 'selection window');
  counts.raid_windows++;
}
console.log(JSON.stringify({...counts, modules:readers.size, distinct_guids:guids.size,
  ordered_span_sha256:digest.digest('hex')}));
