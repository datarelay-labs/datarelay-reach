export const HEADER_BYTES = 36;
export const MAX_PAYLOAD = 4096;
export const MAX_U64 = (1n << 64n) - 1n;
export const Kind = Object.freeze({
  HELLO: 1, HELLO_ACK: 2, REQUEST: 3, RESPONSE: 4, EVENT: 5, CANCEL: 6,
  CREDIT: 7, ERROR: 8, PING: 9, PONG: 10, GOODBYE: 11,
});
export const ErrorCode = Object.freeze({
  BAD_MAGIC: 1, VERSION_MISMATCH: 2, UNKNOWN_KIND: 3, RESERVED_FLAGS: 4,
  PAYLOAD_TOO_LARGE: 5, TRUNCATED_FRAME: 6, BAD_CONTROL: 7, FIELD_RANGE: 8,
  DUPLICATE_REQUEST: 9, FUTURE_GENERATION: 10, CREDIT_VIOLATION: 11,
  BAD_HANDSHAKE: 12,
});

function fail(code) {
  throw Object.assign(new Error(code), {code});
}

function u64(value) {
  if (typeof value !== "bigint" || value < 0n || value > MAX_U64) fail("FIELD_RANGE");
  return value;
}

function uint(value, max) {
  if (!Number.isInteger(value) || value < 0 || value > max) fail("FIELD_RANGE");
}

function validateHeader({version, kind, flags}, length, limit) {
  if (version !== 1) fail("VERSION_MISMATCH");
  if (flags & ~1) fail("RESERVED_FLAGS");
  if (length > limit) fail("PAYLOAD_TOO_LARGE");
  if ((kind < 1 || kind > 11) && !(flags & 1)) fail("UNKNOWN_KIND");
}

const magic = Buffer.from("WIPC");
const utf8 = new TextDecoder("utf-8", {fatal: true, ignoreBOM: true});
const surrogate = /\p{Cs}/u;

// Inspect all serialized tokens, including values shadowed by duplicate object keys.
const jsonTokens = /"(?:[^"\\]|\\[\s\S])*"|[{}\[\]]|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/gu;

function parseControl(bytes) {
  try {
    const source = utf8.decode(bytes);
    const value = JSON.parse(source);
    if (value === null || typeof value !== "object" || Array.isArray(value)) fail("BAD_CONTROL");
    let depth = 0;
    for (const [token] of source.matchAll(jsonTokens)) {
      if (token === "{" || token === "[") {
        if (++depth > 32) fail("BAD_CONTROL");
      } else if (token === "}" || token === "]") {
        depth--;
      } else if (token[0] === '"') {
        if (surrogate.test(JSON.parse(token))) fail("BAD_CONTROL");
      } else if (!Number.isFinite(Number(token))) {
        fail("BAD_CONTROL");
      }
    }
    return value;
  } catch {
    // Report a protocol code without including peer-supplied content.
    fail("BAD_CONTROL");
  }
}

// Accept serialized bytes to preserve key order, whitespace and number spelling.
export function encodeFrame(header, payload) {
  const {version, kind, flags, id, generation, deadline} = header;
  uint(version, 255);
  uint(kind, 255);
  uint(flags, 65535);
  for (const field of [id, generation, deadline]) u64(field);
  const length = payload.byteLength;
  validateHeader(header, length, MAX_PAYLOAD);
  parseControl(payload);
  const frame = Buffer.alloc(HEADER_BYTES + length);
  magic.copy(frame);
  frame[4] = version;
  frame[5] = kind;
  frame.writeUInt16BE(flags, 6);
  frame.writeBigUInt64BE(id, 8);
  frame.writeBigUInt64BE(generation, 16);
  frame.writeBigUInt64BE(deadline, 24);
  frame.writeUInt32BE(length, 32);
  frame.set(payload, HEADER_BYTES);
  return frame;
}

export class FrameDecoder {
  #header = Buffer.alloc(HEADER_BYTES);
  #headerUsed = 0;
  #payload;
  #payloadUsed = 0;
  #closed = false;
  #limit;

  constructor(limit = MAX_PAYLOAD) {
    uint(limit, MAX_PAYLOAD);
    this.#limit = limit;
  }

  get retainedBytes() {
    return HEADER_BYTES + (this.#payload?.length ?? 0);
  }

  #close() {
    this.#closed = true;
    this.#payload = undefined;
  }

  feed(chunk, emit, skip = () => {}) {
    if (this.#closed) throw new Error("decoder closed");
    let offset = 0;
    try {
      while (offset < chunk.length) {
        if (!this.#payload) {
          const count = Math.min(HEADER_BYTES - this.#headerUsed, chunk.length - offset);
          this.#header.set(chunk.subarray(offset, offset + count), this.#headerUsed);
          offset += count;
          this.#headerUsed += count;
          if (this.#headerUsed < HEADER_BYTES) break;
          const h = this.#header;
          if (!h.subarray(0, 4).equals(magic)) fail("BAD_MAGIC");
          const length = h.readUInt32BE(32);
          validateHeader({version: h[4], kind: h[5], flags: h.readUInt16BE(6)}, length, this.#limit);
          this.#payload = Buffer.alloc(length);
        }
        const count = Math.min(this.#payload.length - this.#payloadUsed, chunk.length - offset);
        this.#payload.set(chunk.subarray(offset, offset + count), this.#payloadUsed);
        offset += count;
        this.#payloadUsed += count;
        if (this.#payloadUsed < this.#payload.length) break;
        const h = this.#header;
        const payload = parseControl(this.#payload);
        const frame = {
          version: h[4], kind: h[5], flags: h.readUInt16BE(6),
          id: h.readBigUInt64BE(8), generation: h.readBigUInt64BE(16),
          deadline: h.readBigUInt64BE(24), payload,
        };
        const wireBytes = HEADER_BYTES + this.#payload.length;
        this.#headerUsed = 0;
        this.#payloadUsed = 0;
        this.#payload = undefined;
        if (frame.kind >= 1 && frame.kind <= 11) emit(frame, wireBytes);
        else {
          const {payload: ignored, ...header} = frame;
          skip(header, wireBytes);
        }
      }
    } catch (error) {
      this.#close();
      throw error;
    }
  }

  finish() {
    if (this.#closed) throw new Error("decoder closed");
    this.#close();
    if (this.#headerUsed !== 0) fail("TRUNCATED_FRAME");
  }
}

const add = (a, b) => a > MAX_U64 - b ? MAX_U64 : a + b;

export class CreditWindow {
  #frames = 0n;
  #bytes = 0n;

  get frames() { return this.#frames; }
  get bytes() { return this.#bytes; }

  grant(frames, bytes) {
    u64(frames);
    u64(bytes);
    this.#frames = add(this.#frames, frames);
    this.#bytes = add(this.#bytes, bytes);
  }

  take(wireBytes) {
    u64(wireBytes);
    if (this.#frames === 0n || this.#bytes < wireBytes) return false;
    this.#frames--;
    this.#bytes -= wireBytes;
    return true;
  }
}

function versions(values) {
  if (!Array.isArray(values) || values.length === 0 || values.length > 255 ||
      new Set(values).size !== values.length) fail("BAD_HANDSHAKE");
  for (const version of values) {
    if (!Number.isInteger(version) || version < 1 || version > 255) fail("BAD_HANDSHAKE");
  }
  return values;
}

export function negotiate(offers, supported = [1]) {
  const offered = new Set(versions(offers));
  const local = versions(supported);
  const common = Math.max(0, ...local.filter(version => offered.has(version)));
  return {accepted: common !== 0, version: common || Math.max(...local)};
}

export const MAX_IN_FLIGHT = 256;

// Each endpoint tracks one request direction. Only the worker calls expire.
export class RequestTracker {
  #generation;
  #lastId = 0n;
  #pending = new Map();
  #draining = false;
  #stale = 0n;
  #late = 0n;

  constructor(generation) { this.#generation = u64(generation); }

  get stale() { return this.#stale; }
  get late() { return this.#late; }
  get drained() { return this.#draining && this.#pending.size === 0; }

  acceptGeneration(generation) {
    u64(generation);
    if (generation > this.#generation) fail("FUTURE_GENERATION");
    if (generation === this.#generation) return true;
    this.#stale = add(this.#stale, 1n);
    return false;
  }

  request(generation, id, deadline, now) {
    if (!this.acceptGeneration(generation)) return "STALE";
    u64(id);
    u64(deadline);
    u64(now);
    if (id <= this.#lastId) fail("DUPLICATE_REQUEST");
    this.#lastId = id;
    if (deadline !== 0n && now >= deadline) return "DEADLINE_EXCEEDED";
    if (this.#draining) return "DRAINING";
    if (this.#pending.size === MAX_IN_FLIGHT) return "BUSY";
    this.#pending.set(id, deadline);
    return "DISPATCH";
  }

  cancel(generation, id) {
    if (!this.acceptGeneration(generation)) return "STALE";
    return this.#pending.delete(u64(id)) ? "CANCELLED" : "NOOP";
  }

  complete(generation, id, now) {
    if (!this.acceptGeneration(generation)) return "STALE";
    u64(id);
    u64(now);
    const deadline = this.#pending.get(id);
    if (deadline === undefined) {
      this.#late = add(this.#late, 1n);
      return "LATE";
    }
    this.#pending.delete(id);
    return deadline !== 0n && now >= deadline ? "DEADLINE_EXCEEDED" : "COMPLETE";
  }

  expire(now) {
    u64(now);
    const expired = [];
    for (const [id, deadline] of this.#pending) {
      if (deadline !== 0n && now >= deadline) {
        this.#pending.delete(id);
        expired.push(id);
      }
    }
    return expired;
  }

  goodbye() { this.#draining = true; }

  lost() {
    this.goodbye();
    const ids = [...this.#pending.keys()];
    this.#pending.clear();
    return ids;
  }

  advance(generation) {
    u64(generation);
    if (generation <= this.#generation) fail("FIELD_RANGE");
    const lost = this.lost();
    this.#generation = generation;
    this.#lastId = 0n;
    this.#draining = false;
    return lost;
  }
}
