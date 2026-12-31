import * as fs from 'node:fs';
import {dirname, join, relative, resolve} from 'node:path';
import {isBuiltin} from 'node:module';
import {createHash} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {SourceTextModule} from 'node:vm';
import {treeDigest} from './tree-digest.mjs';

const [mode, root, sha, source] = process.argv.slice(2);
const here = dirname(fileURLToPath(import.meta.url));
const entry = 'worker-host/worker_main.mjs';
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const hash = path => digest(fs.readFileSync(join(root,path)));
const json = path => JSON.parse(fs.readFileSync(join(root,path)));
const check = (ok, why) => { if (!ok) throw Error(why); };
const tree = files => digest(Object.keys(files).sort().map(p => p+' '+files[p]+'\n').join(''));
check(/^[a-f0-9]{40}$/.test(sha), 'invalid revision');

function closure() {
  const files = {}, packages = new Set();
  function copy(name, path = join(source,name)) {
    check(!name.startsWith('../') && fs.realpathSync(path) === path, 'invalid dependency path');
    if (Object.hasOwn(files,name)) return;
    fs.mkdirSync(dirname(join(root,name)),{recursive:true});
    fs.copyFileSync(path,join(root,name));
    files[name] = hash(name);
    if (!/\.[cm]?js$/.test(name)) return;
    const code = fs.readFileSync(path,'utf8');
    // Parse static imports, re-exports and side effects without evaluating the module.
    const deps = new SourceTextModule(code).dependencySpecifiers.slice();
    for (const match of code.matchAll(/\bimport\s*\(\s*(?:["']([^"']+)["'])?/g)) {
      check(match[1], 'non-literal dynamic import in '+name);
      deps.push(match[1]);
    }
    for (const match of code.matchAll(/new URL\(\s*["'](\.[^"']+)["']\s*,\s*import\.meta\.url\s*\)/g)) {
      deps.push(match[1]);
    }
    for (const dep of deps) {
      if (isBuiltin(dep)) continue;
      if (dep.startsWith('.')) copy(relative(source,resolve(source,dirname(name),dep)));
      else packages.add(dep.split('/').slice(0,dep.startsWith('@')?2:1).join('/'));
    }
  }
  copy(entry);
  copy('worker-probe.mjs',join(here,'worker-probe.mjs'));
  for (const file of ['package.json','package-lock.json']) copy(file,join(source,'browser',file));
  return {files, packages:[...packages].sort()};
}

function inventory() {
  const lock = json('package-lock.json').packages;
  const expected = Object.keys(lock).filter(k => k && !lock[k].dev).sort();
  const actual = [];
  function list(dir) {
    for (const item of fs.readdirSync(join(root,dir))) {
      if (item === '.bin' || item === '.package-lock.json') continue;
      const path = join(dir,item);
      check(fs.lstatSync(join(root,path)).isDirectory(),'invalid installed package');
      if (item.startsWith('@')) { list(path); continue; }
      actual.push(path);
      const pkg = json(path+'/package.json');
      check(pkg.version === lock[path]?.version && pkg.name === path.split('node_modules/').at(-1),'package mismatch '+path);
      if (fs.existsSync(join(root,path,'node_modules'))) list(join(path,'node_modules'));
    }
  }
  list('node_modules');
  check(JSON.stringify(expected) === JSON.stringify(actual.sort()), 'installed packages differ from lock');
  const chromium = json('node_modules/playwright-core/browsers.json').browsers.find(b=>b.name==='chromium')?.revision;
  check(/^\d+$/.test(chromium) && fs.statSync(join(process.env.PLAYWRIGHT_BROWSERS_PATH,'chromium-'+chromium)).isDirectory(),'missing Chromium build');
  // Every file that is installed, not only its name and version: the packages, and the browser they start.
  const cache = process.env.PLAYWRIGHT_BROWSERS_PATH, browsers = {};
  for (const name of ['chromium-'+chromium,'chromium_headless_shell-'+chromium])
    if (fs.existsSync(join(cache,name))) browsers[name] = treeDigest(join(cache,name));
  return {node:process.version, chromium, browsers, modules_sha256:treeDigest(join(root,'node_modules')), playwright:lock['node_modules/playwright'].version,
    ajv:lock['node_modules/ajv'].version, lock_sha256:hash('package-lock.json')};
}

const startable = name => {
  const root = join(process.env.PLAYWRIGHT_BROWSERS_PATH,name);
  return fs.readdirSync(root,{withFileTypes:true}).filter(d=>d.isDirectory()).some(d=>['chrome','chrome-headless-shell','headless_shell'].some(file => {
    const info = fs.statSync(join(root,d.name,file),{throwIfNoEntry:false});
    return info?.isFile() && info.size > 0 && (info.mode & 0o111);
  }));
};

if (mode === 'build') {
  const {files, packages} = closure();
  if (process.env.NPM_CI) execFileSync('/bin/sh',['-ec',process.env.NPM_CI],{cwd:root,stdio:'ignore'});
  else execFileSync('npm',['ci','--omit=dev','--ignore-scripts'],{cwd:root,stdio:'ignore'});
  const manifest = {source_sha:sha, ...inventory(), packages, files, tree_sha256:tree(files)};
  fs.writeFileSync(join(root,'WORKER.json'),JSON.stringify(manifest,null,2)+'\n');
  fs.writeFileSync(join(root,'WORKER.sha256'),hash('WORKER.json')+'\n');
} else check(mode === 'verify' || mode === 'verify-previous','invalid operation');
const m = json('WORKER.json');
// A release of before manifests named the installed trees names neither. As the way back it is held to what it does name;
// its manifest is pinned, so nobody takes the names out of a newer one. A candidate always names both.
const unnamed = mode === 'verify-previous' && !('modules_sha256' in m) && !('browsers' in m) ? ['modules_sha256','browsers'] : [];
check(hash('WORKER.json') === fs.readFileSync(join(root,'WORKER.sha256'),'utf8').trim() &&
      m.source_sha === sha && m.files[entry] && m.files['worker-probe.mjs'] &&
      m.tree_sha256 === tree(m.files),'worker manifest mismatch');
for (const [path, expected] of Object.entries(m.files)) {
  check(resolve(root,path).startsWith(root+'/') && fs.realpathSync(join(root,path)) === join(root,path) &&
    hash(path) === expected,'worker file mismatch');
}
// The release says which Node.js it may run on.
if (m.files['worker-host/node_floor.mjs']) {
  const {nodeProblem} = await import(join(root,'worker-host/node_floor.mjs'));
  check(nodeProblem(process.version) === null, nodeProblem(process.version));
}
const line = version => version.split('.')[0];
for (const [key,value] of Object.entries(inventory())) {
  if (unnamed.includes(key)) {
    // Not which browser it was, but that there is one: a folder that was emptied is no way back.
    if (key === 'browsers') for (const name of Object.keys(value)) check(startable(name),'no browser in '+name);
    continue;
  }
  // A security update replaces the Node.js of the server and must not take the way back to the release before. Its line stays.
  if (key === 'node') { check(line(m.node) === line(value),'worker runtime mismatch: Node.js was '+m.node); continue; }
  check(JSON.stringify(m[key]) === JSON.stringify(value),'worker runtime mismatch: '+key);
}
for (const name of m.packages) check(json('package-lock.json').packages['node_modules/'+name] &&
  fs.existsSync(join(root,'node_modules',name,'package.json')),'unlocked import '+name);
