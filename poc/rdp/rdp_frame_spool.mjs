import {createHash} from "node:crypto";
import {constants} from "node:fs";
import {open, unlink} from "node:fs/promises";
import {join} from "node:path";
import {decimal, requireProtocol} from "../worker-host/channel.mjs";

export const MAX_CAPTURE_BYTES = 40 * 1024 * 1024;
const files = new WeakMap();

export function validateSpool(spool, generation) {
  requireProtocol(spool && Object.keys(spool).length === 5 &&
    typeof spool.id === "string" && /^[0-9a-f]{16}$/u.test(spool.id) &&
    spool.ownerGeneration === String(generation) && spool.mediaType === "image/png" &&
    typeof spool.sha256 === "string" && /^[0-9a-f]{64}$/u.test(spool.sha256) &&
    decimal(spool.byteLength) && BigInt(spool.byteLength) > 0n && BigInt(spool.byteLength) <= BigInt(MAX_CAPTURE_BYTES));
}

export function bindFrameSpool(frame, directory, generation, isCurrent = () => true) {
  validateSpool(frame.spool, generation);
  requireProtocol(!files.has(frame));
  files.set(frame, {path: join(directory, frame.spool.id), spool: Object.freeze({...frame.spool}), isCurrent});
}

export async function withVerifiedFrame(frame, consume) {
  const binding = files.get(frame);
  requireProtocol(binding);
  const {path, spool, isCurrent} = binding;
  requireProtocol(isCurrent());
  files.delete(frame);
  try {
    const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const stat = await file.stat();
      const size = Number(spool.byteLength);
      requireProtocol(stat.isFile() && stat.uid === process.getuid() &&
        (stat.mode & 0o777) === 0o600 && stat.size === size);
      const encoded = Buffer.alloc(size + 1);
      let count = 0;
      while (count < encoded.length) {
        const {bytesRead} = await file.read(encoded, count, encoded.length - count, count);
        if (bytesRead === 0) break;
        count += bytesRead;
      }
      requireProtocol(count === size);
      const png = encoded.subarray(0, size);
      requireProtocol(createHash("sha256").update(png).digest("hex") === spool.sha256);
      requireProtocol(isCurrent());
      return await consume(png, spool);
    } finally {
      await file.close();
    }
  } finally {
    await unlink(path).catch(() => {});
  }
}
