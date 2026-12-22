import { execFileSync } from 'node:child_process';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const repo = 'yumeDusk/mc-resource-translations';
export const sha = data => createHash('sha256').update(data).digest('hex');
export const message = payload => Buffer.concat([Buffer.from('PCL-TRANSLATIONS-V1\n'), payload]);
export const git = (cwd, ...args) => execFileSync('git', ['-c','core.hooksPath=NUL','-C',cwd,...args],
  {maxBuffer: 8*1024*1024, windowsHide:true});
export function check(value, reason) { if (!value) throw new Error(reason); }
const validPath = /^(projects\/(mr\/[a-zA-Z0-9]{1,32}|cf\/[0-9]{1,16})\/(en|ja|zh-CN)|hashes\/(en|ja|zh-CN)\/[a-f0-9]{2})\.json$/;
export function filesAt(dir, ref) {
  const files = {};
  const records = git(dir,'ls-tree','-rz',ref,'--','projects','hashes').toString().split('\0').filter(Boolean);
  for (const record of records) {
    const [info,path] = record.split('\t');
    check(record.split('\t').length === 2 && info.startsWith('100644 blob ') && validPath.test(path),'Unexpected file');
    const data = git(dir,'show',ref+':'+path);
    check(data.length <= 1048576,'Split oversized shard');
    const rows = JSON.parse(data);
    check(Array.isArray(rows) && rows.length <= 5000,'Invalid shard');
    const seen = new Set();
    for (const row of rows) {
      const {project,field,srcLang,targetLang,hash,translated} = row;
      const key = [field,srcLang,hash].join('/');
      check(Object.keys(row).sort().join(',') === 'field,hash,project,srcLang,targetLang,translated'
        && ['title','summary','body'].includes(field) && ['en','ja','zh-CN'].includes(srcLang)
        && typeof hash === 'string' && /^[a-f0-9]{64}$/.test(hash)
        && typeof translated === 'string' && translated.trim() && Buffer.byteLength(translated) <= 2048
        && !/[<>@\\\p{Cc}\p{Cf}]|:\/\/|www\.|\]\(/iu.test(translated)
        && !seen.has(key) && (project === '*' ? 'hashes/'+targetLang+'/'+hash.slice(0,2)+'.json'
          : 'projects/'+project.replace(':','/')+'/'+targetLang+'.json') === path,'Invalid entry');
      seen.add(key);
    }
    files[path] = {bytes:data.length,sha256:sha(data)};
  }
  return files;
}

export function verifyAt(dir, ref, raw, allowExpired=false) {
  const envelope = git(dir,'show',ref+':channel.json');
  check(envelope.length <= 2097152 && raw.length === 32,'Size error');
  const json = JSON.parse(envelope);
  const payload = Buffer.from(json.payloadBase64,'base64');
  const key = createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),raw]),format:'der',type:'spki'});
  check(verify(null,message(payload),key,Buffer.from(json.signatureBase64,'base64')),'Signature rejected');
  const m = JSON.parse(payload);
  check(m.schema === 1 && m.repo === repo && m.channel === 'stable' && m.keyId === sha(raw)
    && Number.isSafeInteger(m.sequence) && m.sequence > 0 && /^[a-f0-9]{40}$/.test(m.dataCommit)
    && Date.parse(m.issuedAt) <= Date.now()+300000 && Date.parse(m.expiresAt) > Date.parse(m.issuedAt)
    && Date.parse(m.expiresAt)-Date.parse(m.issuedAt) <= 90*86400000
    && (allowExpired || Date.parse(m.expiresAt)>Date.now()),'Invalid manifest');
  git(dir,'merge-base','--is-ancestor',m.dataCommit,ref);
  git(dir,'diff','--exit-code','--quiet',m.dataCommit,ref,'--','projects','hashes');
  check(JSON.stringify(filesAt(dir,m.dataCommit)) === JSON.stringify(m.files),'Data mismatch');
  return m;
}

export function validate(dir,base,head,raw) {
  git(dir,'merge-base','--is-ancestor',base,head);
  const prior = git(dir,'ls-tree',base,'channel.json').length ? verifyAt(dir,base,raw,true).sequence : 0;
  const changes = git(dir,'diff','--no-renames','--name-only','-z',base,head).toString().split('\0').filter(Boolean);
  check(changes.every(path => path==='channel.json' || validPath.test(path)),'Non-data change');
  const current = verifyAt(dir,head,raw);
  check(current.sequence > prior,'Sequence must increase');
  return current;
}

if (fileURLToPath(import.meta.url) === process.argv[1]) {
  validate('.',process.argv[2],process.argv[3],Buffer.from(process.env.PCL_PUBLIC_KEY,'base64'));
}
