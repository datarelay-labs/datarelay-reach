import assert from "node:assert/strict";
import {createHash, randomBytes} from "node:crypto";
import {mkdtemp, readdir, rm, writeFile} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {test} from "node:test";
import {createFileSpool, fileChunk, fileLimits} from "../browser/file_spool.mjs";
import {captureArtifactLimits, createSessionArtifacts} from "../browser/session_artifacts.mjs";
import {registerRdpFrame} from "./rdp_evidence_registry.mjs";
import {bindFrameSpool} from "./rdp_frame_spool.mjs";
import {encodeFramePng} from "./fixtures/frame_png.mjs";

const origin = "https://fixture.invalid";
const surface = "rdp-test-session";
const capturedAt = "2025-01-02T03:04:05.000Z";
const smallFrame = {width: 1, height: 1, revision: 27, format: "bgra", pixels: Buffer.from([1, 2, 3, 0])};

async function capture(t, frame = smallFrame, png = encodeFramePng(frame)) {
  const directory = await mkdtemp(join(tmpdir(), "rdp-frame-"));
  t.after(() => rm(directory, {recursive: true, force: true}));
  const id = "0000000000000001";
  const handle = {width: frame.width, height: frame.height, revision: frame.revision,
    format: "png", capturedAt, spool: {id, ownerGeneration: "1", mediaType: "image/png",
      byteLength: String(png.length), sha256: createHash("sha256").update(png).digest("hex")}};
  await writeFile(join(directory, id), png, {mode: 0o600});
  bindFrameSpool(handle, directory, 1n);
  return handle;
}

function store(t, options = {}) {
  const artifacts = createSessionArtifacts({origin, verify: async () => ({authenticated: true}), ...options});
  t.after(() => artifacts.close());
  return artifacts;
}

function verifyEvidence(result, metadata, png, frame, delivery) {
  const expected = {
    mime_type: "image/png", sha256: createHash("sha256").update(png).digest("hex"),
    bytes: png.length, width: frame.width, height: frame.height, captured_at: capturedAt, source: "rdp"
  };
  assert.deepEqual(result, {status: "OK", artifact_id: metadata.id, ...expected, revision: frame.revision, delivery});
  for (const [key, value] of Object.entries(expected)) assert.equal(metadata[key], value, key);
  assert.deepEqual(metadata.scope, {origin, surface});
}

test("registers the exact PNG in binding-scoped viewable capture storage", async t => {
  const artifacts = store(t);
  const result = await registerRdpFrame({artifacts, frame: await capture(t), capturedAt, surface});
  const saved = await artifacts.read(result.artifact_id, {limit: captureArtifactLimits.maxBytes});
  assert.equal(saved.status, "OK");
  const png = encodeFramePng(smallFrame);
  assert.deepEqual(saved.data.bytes, png);
  assert.match(saved.data.metadata.uri, /^isoc-artifact:\/\/capture\//);
  verifyEvidence(result, saved.data.metadata, png, smallFrame, "capture");
  const peer = store(t);
  const peerResult = await registerRdpFrame({artifacts: peer, frame: await capture(t), capturedAt, surface});
  assert.deepEqual(await peer.read(result.artifact_id), {status: "NOT_OBSERVED"});
  assert.deepEqual(await peer.attachments([result.artifact_id]), {status: "NOT_OBSERVED"});
  assert.deepEqual((await peer.list()).data.artifacts.map(({id}) => id), [peerResult.artifact_id]);
  peer.clear();
  assert.deepEqual(await peer.read(peerResult.artifact_id), {status: "NOT_OBSERVED"});
  assert.deepEqual((await artifacts.read(result.artifact_id)).data.bytes, png);
});

test("rejects invalid frame input before storing evidence", async t => {
  const artifacts = store(t);
  for (const frame of [
    null, {...smallFrame, revision: undefined}, {...smallFrame, width: 2}, {...smallFrame, height: 0},
    {...smallFrame, format: "rgb"}, {...smallFrame, pixels: [1, 2, 3, 4]}
  ]) {
    assert.deepEqual(await registerRdpFrame({artifacts, frame}), {status: "BAD_FRAME"});
  }
  assert.deepEqual(await registerRdpFrame({artifacts, frame: smallFrame, capturedAt: "invalid"}), {status: "BAD_FRAME"});
  assert.deepEqual((await artifacts.list()).data.artifacts, []);
});

test("returns capture quota denials unchanged", async t => {
  const artifacts = store(t);
  const register = async () => registerRdpFrame({artifacts, frame: await capture(t)});
  for (let i = 0; i < captureArtifactLimits.maxItems; i++) assert.equal((await register()).status, "OK");
  assert.deepEqual(await register(), {status: "ARTIFACT_LIMIT"});
});

test("spools a PNG above the capture limit, preserving its metadata and every chunk", async t => {
  const root = await mkdtemp(join(tmpdir(), "rdp-evidence-"));
  try {
    const spool = await createFileSpool(root);
    const limits = {...fileLimits, file: 64 * 1024 * 1024};
    const artifacts = createSessionArtifacts({origin, spool, limits, verify: async () => ({authenticated: true})});
    const limited = createSessionArtifacts({
      origin, spool, limits: {...limits, file: captureArtifactLimits.maxBytes},
      verify: async () => ({authenticated: true})
    });
    try {
      const pixels = randomBytes(3840 * 2160 * 4);
      const frame = {width: 3840, height: 2160, revision: 28, format: "rgba"};
      const png = encodeFramePng({...frame, pixels});
      assert.ok(png.length > captureArtifactLimits.maxBytes);
      const result = await registerRdpFrame({artifacts, frame: await capture(t, frame, png), capturedAt, surface});
      assert.equal(result.status, "OK");
      const [metadata] = (await artifacts.list()).data.artifacts;
      assert.equal(metadata.kind, "download");
      verifyEvidence(result, metadata, png, frame, "file");
      assert.deepEqual(await artifacts.read(result.artifact_id, {limit: captureArtifactLimits.maxBytes}),
        {status: "ARTIFACT_READ_BUSY"});
      for (let offset = 0; offset < png.length; offset += fileChunk) {
        const saved = await artifacts.read(result.artifact_id, {offset, deferDelivery: true});
        assert.equal(saved.status, "OK");
        assert.equal(saved.data.range_start, offset);
        assert.deepEqual(saved.data.bytes, png.subarray(offset, offset + fileChunk));
      }
      assert.deepEqual(await limited.read(result.artifact_id), {status: "NOT_OBSERVED"});
      limited.clear();
      assert.deepEqual(await registerRdpFrame({artifacts: limited, frame: await capture(t, frame, png)}), {status: "ARTIFACT_LIMIT"});
      // The encoder's 4K pixel limit keeps valid frames below 64 MiB. Exercise the
      // default hard ceiling directly at the store boundary with an oversized buffer.
      assert.deepEqual(artifacts.storeRdpEvidence(Buffer.alloc(limits.file + 1), surface, result),
        {status: "ARTIFACT_LIMIT"});
      assert.deepEqual((await limited.list()).data.artifacts, []);
      assert.deepEqual((await artifacts.list()).data.artifacts.map(({id}) => id), [result.artifact_id]);
      assert.deepEqual((await readdir(spool.directory)).filter(name => /^[a-f0-9-]{36}$/.test(name)),
        [result.artifact_id]);
    } finally {
      limited.close();
      artifacts.close();
      await spool.close();
    }
  } finally {
    await rm(root, {recursive: true, force: true});
  }
});


test("a cropped artifact keeps PNG dimensions and the parent desktop region", async t => {
  const artifacts = store(t);
  const png = encodeFramePng(smallFrame);
  const frame = await capture(t, smallFrame, png);
  const region = {x: 300, y: 200, width: 1, height: 1};
  Object.assign(frame, {width: 640, height: 480, region});
  const result = await registerRdpFrame({artifacts, frame, surface});
  assert.equal(result.status, "OK");
  const saved = await artifacts.read(result.artifact_id);
  assert.deepEqual(saved.data.bytes, png);
  for (const metadata of [result, saved.data.metadata]) {
    assert.deepEqual(metadata.region, region);
    assert.deepEqual([metadata.width, metadata.height], [1, 1]);
    assert.deepEqual([metadata.desktop_width, metadata.desktop_height], [640, 480]);
  }
});
