// Offline adapter for reviewed REA 7.0.0 pure parser modules; not REA CLI/MCP.
const fs=require('node:fs'), path=require('node:path'), os=require('node:os'), crypto=require('node:crypto');
const [src,input,out]=process.argv.slice(2); if(!src||!input||!out) throw Error('usage: node rea-subset.cjs REA/src image.fd output.json');
const mode = process.argv[5];
if (mode && mode !== '--node-transform') throw Error('unknown transform mode');
const transform = mode === '--node-transform'
  ? code => require('node:module').stripTypeScriptTypes(code, {mode: 'transform'})
  : code => {
      const ts = require('typescript');
      return ts.transpileModule(code, {compilerOptions: {
        target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022, verbatimModuleSyntax: true
      }}).outputText;
    };
const files=['domain/binaryContainer','domain/virtualFileMapping','domain/parseFailure','domain/result','domain/internalInvariant','domain/budget','domain/uefi/uefiLimits','kernel/byteToHex','uefi/FirmwareVolume','uefi/FfsFile','uefi/FfsSections','uefi/UefiBytes','uefi/UefiGuid','uefi/UefiCodeTables','uefi/UefiPspDirectory'];
const temp=fs.mkdtempSync(path.join(os.tmpdir(),'rea-reviewed-'));
(async()=>{try{
fs.writeFileSync(path.join(temp,'package.json'),'{"type":"module"}');
for (const f of files) {
  const code = fs.readFileSync(path.join(src, f+'.ts'), 'utf8');
  const dest = path.join(temp, f+'.js');
  fs.mkdirSync(path.dirname(dest), { recursive:true });
  fs.writeFileSync(dest, transform(code));
}
const load=f=>import(require('node:url').pathToFileURL(path.join(temp,'uefi',f+'.js')).href);
const {scanFirmwareVolumes}=await load('FirmwareVolume');const {readFfsHeader,checkFfsFileIntegrity}=await load('FfsFile');const {walkSections}=await load('FfsSections');const {scanPspDirectories}=await load('UefiPspDirectory');
const b=fs.readFileSync(input);const sha=x=>crypto.createHash('sha256').update(x).digest('hex');const region={buffer:b,start:0,end:b.length,origin:0};const scan=scanFirmwareVolumes(region,1024);const psp=scanPspDirectories(b,()=>true);
const volumes=scan.volumes.map(({header:h})=>{const r={buffer:b,start:h.localBase,end:h.localBase+h.declaredLength,origin:h.absoluteBase};let p=h.firstFileLocal;const files=[];let stop='end';if(h.fileSystem!=='unsupported')while(p<r.end){const f=readFfsHeader(r,p,h);if(f.kind!=='file'){stop=f.kind;break;}const x=f.header;const sections=x.body&&x.typeCode!==1&&x.typeCode!==0xf0&&x.headerChecksumValid?walkSections({...r,start:x.body.start,end:x.body.end,origin:x.body.start}):null;files.push({offset:x.absoluteBase,length:x.observedLength,guid:x.nameGuid,type:x.typeCode,headerChecksum:x.headerChecksumValid,integrity:checkFfsFileIntegrity(r,x).verdict,sha256:sha(b.subarray(p,p+x.observedLength)),sections:sections?.sections.map(s=>({offset:s.absoluteBase,length:s.observedLength,type:s.typeCode,compression:s.compression.kind,content:s.content.kind,malformed:s.malformed,truncated:s.truncated}))??[],sectionRemainder:sections?.remainder??null});if(f.nextLocal<=p)throw Error('non-progress');p=f.nextLocal;}else stop='unsupported-filesystem';return {offset:h.absoluteBase,length:h.declaredLength,filesystem:h.fileSystem,guid:h.fileSystemGuid,checksum:h.checksumValid,sha256:sha(b.subarray(r.start,r.end)),stop,stopOffset:p,files};});
const report={input:{size:b.length,sha256:sha(b)},volumes,rejected:scan.rejected,limit:scan.limit,psp:{tables:psp.tables.map(t=>({offset:t.offset,length:t.length,magic:t.tableMagic,entries:t.totalEntries})),candidates:psp.candidates}};fs.writeFileSync(out,JSON.stringify(report,null,2)+'\n',{flag:'wx'}); console.log(JSON.stringify({volumes:volumes.map(({files,...v})=>({...v,files:files.length,sections:files.reduce((n,f)=>n+f.sections.length,0)})),rejected:scan.rejected,psp:report.psp},null,2));
}finally{fs.rmSync(temp,{recursive:true,force:true});}})().catch(e=>{console.error(e);process.exitCode=1;});
