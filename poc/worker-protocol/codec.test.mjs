import assert from "node:assert/strict";
import {test} from "node:test";
import {
  CreditWindow, encodeFrame, FrameDecoder, HEADER_BYTES, Kind, MAX_IN_FLIGHT,
  MAX_PAYLOAD, negotiate, RequestTracker,
} from "./codec.mjs";
import {loadVectors, vectorHeader} from "./vector_io.mjs";

function check(expected, run) {
  if (expected.error) assert.throws(run, {code: expected.error});
  else assert.deepEqual(run(), expected.expected);
}

function decode(chunks, limit) {
  const frames = [];
  const decoder = new FrameDecoder(limit);
  for (const chunk of chunks) {
    decoder.feed(chunk, ({id, generation, deadline, ...fields}) => {
      frames.push({...fields, id: String(id), generation: String(generation), deadline: String(deadline)});
    });
  }
  decoder.finish();
  return frames;
}

function runSequence(vector) {
  const tracker = new RequestTracker(1n);
  const credit = new CreditWindow();
  const decoder = new FrameDecoder();
  const trackerOps = {
    request: (...args) => tracker.request(...args),
    cancel: (...args) => tracker.cancel(...args),
    complete: (...args) => tracker.complete(...args),
    generation: generation => tracker.acceptGeneration(generation),
    expire: now => tracker.expire(now).map(String),
    goodbye: () => { tracker.goodbye(); return null; },
    lost: () => tracker.lost().map(String),
    advance: generation => tracker.advance(generation).map(String),
    counters: () => [String(tracker.stale), String(tracker.late)],
    drained: () => tracker.drained,
  };
  const creditOps = {
    grant: (...args) => { credit.grant(...args); return null; },
    take: bytes => credit.take(bytes),
    balance: () => [String(credit.frames), String(credit.bytes)],
  };
  for (const step of vector.steps) {
    if (step.op === "feed_response") {
      check(step, () => {
        const dispositions = [];
        decoder.feed(Buffer.from(step.args[0], "hex"), frame => {
          assert.equal(frame.kind, Kind.RESPONSE);
          dispositions.push(tracker.complete(frame.generation, frame.id, 0n));
        });
        return dispositions;
      });
    } else if (vector.machine === "negotiation") check(step, () => negotiate(...step.args));
    else {
      const ops = vector.machine === "tracker" ? trackerOps : creditOps;
      check(step, () => ops[step.op](...step.args.map(BigInt)));
    }
  }
  decoder.finish();
}

const vectors = loadVectors();
test("shared vectors have unique names and at least 80 cases", () => {
  assert.ok(vectors.length >= 80);
  assert.equal(new Set(vectors.map(vector => vector.name)).size, vectors.length);
});

for (const vector of vectors) {
  test(vector.name, () => {
    switch (vector.kind) {
      case "encode":
        return check({...vector, expected: vector.hex}, () =>
          encodeFrame(vectorHeader(vector.header), Buffer.from(vector.payloadHex, "hex")).toString("hex"));
      case "decode":
        return check(vector, () => decode([Buffer.from(vector.hex, "hex")], vector.limit));
      case "sequence":
        return runSequence(vector);
      default:
        assert.fail(`Unexpected vector kind ${vector.kind}`);
    }
  });
}

const sample = vectors.find(vector => vector.name === "decode coalesced optional frame between known frames");
const stream = Buffer.from(sample.hex, "hex");

test("incremental decoder preserves frames at every split point and byte by byte", () => {
  for (let index = 0; index <= stream.length; index++) {
    assert.deepEqual(decode([stream.subarray(0, index), stream.subarray(index)]), sample.expected);
  }
  assert.deepEqual(decode(Array.from(stream, byte => Uint8Array.of(byte))), sample.expected);
});

test("incremental decoder handles seeded random chunking, including a maximum payload", () => {
  const large = vectors.find(vector => vector.name === "decode maximum control length");
  const bytes = Buffer.concat([stream, Buffer.from(large.hex, "hex"), stream]);
  const expected = [...sample.expected, ...large.expected, ...sample.expected];
  let seed = 49;
  for (let run = 0; run < 64; run++) {
    const chunks = [];
    for (let offset = 0; offset < bytes.length;) {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      const next = offset + (seed >>> 24) + 1;
      chunks.push(bytes.subarray(offset, next));
      offset = next;
    }
    assert.deepEqual(decode(chunks), expected);
  }
});

test("oversized length flood retains only a header after rejection", () => {
  const header = Buffer.from(vectors.find(vector => vector.name === "payload length u32 maximum").hex, "hex");
  const flood = Buffer.concat(Array(4096).fill(header));
  for (let run = 0; run < 64; run++) {
    const decoder = new FrameDecoder();
    decoder.feed(flood.subarray(0, HEADER_BYTES - 1), assert.fail);
    assert.equal(decoder.retainedBytes, HEADER_BYTES);
    assert.throws(() => decoder.feed(flood.subarray(HEADER_BYTES - 1), assert.fail),
      {code: "PAYLOAD_TOO_LARGE"});
    assert.equal(decoder.retainedBytes, HEADER_BYTES);
    assert.throws(() => decoder.feed(flood, assert.fail), /decoder closed/u);
  }
  const decoder = new FrameDecoder();
  const large = vectors.find(vector => vector.name === "decode maximum control length");
  decoder.feed(Buffer.from(large.hex, "hex").subarray(0, HEADER_BYTES), assert.fail);
  assert.equal(decoder.retainedBytes, HEADER_BYTES + MAX_PAYLOAD);
  assert.throws(() => decoder.finish(), {code: "TRUNCATED_FRAME"});
  assert.equal(decoder.retainedBytes, HEADER_BYTES);
});

test("optional frames expose accounting metadata without emitting a message", () => {
  const decoder = new FrameDecoder();
  const accounting = [];
  decoder.feed(stream, (frame, size) => accounting.push([frame.kind, size]), (header, size) => {
    assert.equal(Object.hasOwn(header, "payload"), false);
    accounting.push([header.kind, size]);
  });
  decoder.finish();
  assert.deepEqual(accounting, [[Kind.PING, 49], [90, 38], [Kind.PONG, 49]]);
});

test("request tracker caps pending state and admits again after completion", () => {
  const tracker = new RequestTracker(1n);
  const bound = BigInt(MAX_IN_FLIGHT);
  for (let id = 1n; id <= bound; id++) assert.equal(tracker.request(1n, id, 0n, 0n), "DISPATCH");
  assert.equal(tracker.request(1n, bound + 1n, 0n, 0n), "BUSY");
  assert.equal(tracker.complete(1n, 1n, 0n), "COMPLETE");
  assert.equal(tracker.request(1n, bound + 2n, 0n, 0n), "DISPATCH");
  assert.equal(tracker.lost().length, MAX_IN_FLIGHT);
});
