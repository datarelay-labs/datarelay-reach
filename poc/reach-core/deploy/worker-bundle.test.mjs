import test from 'node:test';
import assert from 'node:assert/strict';
import * as fs from 'node:fs';
import {tmpdir} from 'node:os';
import {join, dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {treeDigest} from './tree-digest.mjs';

test('a pinned manifest must name both installed trees', t => {
  const root = fs.mkdtempSync(join(tmpdir(),'worker-'));
  t.after(() => fs.rmSync(root,{recursive:true,force:true}));
  const write = (name, value) => {
    const path = join(root,name);
    fs.mkdirSync(dirname(path),{recursive:true});
    fs.writeFileSync(path,value);
    return createHash('sha256').update(value).digest('hex');
  };
  const packages = {};
  for (const name of ['playwright-core','playwright','ajv']) {
    const key = 'node_modules/'+name;
    packages[key] = {name,version:'1'};
    write(key+'/package.json',JSON.stringify(packages[key]));
  }
  write('node_modules/playwright-core/browsers.json',JSON.stringify({browsers:[{name:'chromium',revision:'1'}]}));
  write('chromium-1/browser','test');
  const files = {};
  for (const path of ['worker-host/worker_main.mjs','worker-probe.mjs']) files[path] = write(path,'');
  const manifest = {source_sha:'a'.repeat(40),files,packages:[],node:process.version,chromium:'1',
    tree_sha256:createHash('sha256').update(Object.keys(files).sort().map(p=>p+' '+files[p]+'\n').join('')).digest('hex'),
    lock_sha256:write('package-lock.json',JSON.stringify({packages})),playwright:'1',ajv:'1',
    modules_sha256:treeDigest(join(root,'node_modules')),browsers:{'chromium-1':treeDigest(join(root,'chromium-1'))}};
  const verify = m => {
    write('WORKER.sha256',write('WORKER.json',JSON.stringify(m)));
    return spawnSync(process.execPath,['--experimental-vm-modules',fileURLToPath(new URL('./worker-bundle.mjs',import.meta.url)),
      'verify',root,manifest.source_sha],{env:{...process.env,PLAYWRIGHT_BROWSERS_PATH:root},encoding:'utf8'});
  };
  const valid = verify(manifest);
  assert.equal(valid.status,0,valid.stderr);
  for (const key of ['modules_sha256','browsers']) {
    const bad = verify({...manifest,[key]:undefined});
    assert.notEqual(bad.status,0,key);
    assert.match(bad.stderr,new RegExp('worker runtime mismatch: '+key));
  }
});
