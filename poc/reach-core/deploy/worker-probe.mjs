// Copied to the bundle root. No REQUEST frame, browser or customer session.
import {spawn} from 'node:child_process';
import {readFileSync, readlinkSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {dirname, join} from 'node:path';
import {Kind, MAX_PAYLOAD} from './worker-protocol/codec.mjs';
import {channel, capability, clock, credit} from './worker-host/channel.mjs';

const cwd = dirname(fileURLToPath(import.meta.url));
const script = join(cwd, 'worker-host/worker_main.mjs');
if (process.argv[2] !== script) throw Error('unexpected worker path');
const env = {};
for (const key of ['PATH','LANG','LC_ALL','TZ','PLAYWRIGHT_BROWSERS_PATH']) {
  if (process.env[key] !== undefined) env[key] = process.env[key];
}
const child = spawn(process.execPath, [script], {cwd, env, stdio:['pipe','pipe','ignore']});
let accepted = false, closed = false;
const fail = () => { process.exitCode = 1; child.kill('SIGKILL'); };
const timer = setTimeout(fail, 10000);
child.on('error', fail);
child.on('close', code => {
  clearTimeout(timer);
  if (code !== 0 || !closed || process.exitCode) process.exitCode = 1;
  else console.log(JSON.parse(readFileSync(join(cwd,'WORKER.json'))).source_sha);
});
const wire = channel(child.stdout, child.stdin, {
  generation: 1n,
  loss(error) { if (error || !closed) fail(); },
  receive({kind,payload}) {
    if (accepted && kind === Kind.GOODBYE) {
      closed = true;
      wire.end();
      return;
    }
    if (accepted || kind !== Kind.HELLO_ACK || payload.accepted !== true ||
        payload.version !== 1 || payload.workerKind !== 'browser' ||
        payload.clock !== clock || !payload.capabilities.includes(capability)) return fail();
    wire.establish(payload);
    const proc = '/proc/' + child.pid;
    const args = readFileSync(proc+'/cmdline','utf8').split('\0');
    if (readlinkSync(proc+'/cwd') !== cwd || args.length !== 3 ||
        args[0] !== process.execPath || args[1] !== script) return fail();
    accepted = true;
    wire.send(Kind.GOODBYE);
  }
});
wire.send(Kind.HELLO,{versions:[1],workerKind:'browser',capabilities:[capability],credit,maxPayload:MAX_PAYLOAD,clock});
