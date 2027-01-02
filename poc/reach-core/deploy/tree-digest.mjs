import * as fs from 'node:fs';
import {createHash} from 'node:crypto';
import {join} from 'node:path';

// One name for everything in a directory: each file with its path, its bytes and whether it can be run, each link with where
// it leads. The Core makes the same one at its start (tree_digest in config.rs).
export function treeDigest(root) {
  const entries = new Map();
  const buffer = Buffer.allocUnsafe(1 << 20);
  (function walk(directory) {
    for (const item of fs.readdirSync(join(root,directory))) {
      const name = directory ? directory+'/'+item : item;
      const path = join(root,name), info = fs.lstatSync(path);
      if (info.isDirectory()) { walk(name); continue; }
      // Written by the browser driver at its first start.
      if (name === 'DEPENDENCIES_VALIDATED') continue;
      const hash = createHash('sha256');
      if (info.isSymbolicLink()) {
        entries.set(name,'l'+hash.update(fs.readlinkSync(path)).digest('hex'));
        continue;
      }
      const file = fs.openSync(path);
      try { for (let read; (read = fs.readSync(file,buffer)) > 0;) hash.update(buffer.subarray(0,read)); }
      finally { fs.closeSync(file); }
      entries.set(name,(info.mode & 0o111 ? 'x' : '-')+hash.digest('hex'));
    }
  })('');
  const whole = createHash('sha256');
  for (const name of [...entries.keys()].sort((a,b) => Buffer.compare(Buffer.from(a),Buffer.from(b))))
    whole.update(name+' '+entries.get(name)+'\n');
  return whole.digest('hex');
}

if (import.meta.main) console.log(treeDigest(process.argv[2]));
