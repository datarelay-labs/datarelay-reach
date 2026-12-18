import assert from "node:assert/strict";
import {createHash, randomBytes} from "node:crypto";
import {test} from "node:test";
import {crc32, inflateSync} from "node:zlib";
import {describeFrame, encodeFramePng} from "./fixtures/frame_png.mjs";

function paeth(left, above, upperLeft) {
  const estimate = left + above - upperLeft;
  const a = Math.abs(estimate - left);
  const b = Math.abs(estimate - above);
  const c = Math.abs(estimate - upperLeft);
  if (a <= b && a <= c) return left;
  return b <= c ? above : upperLeft;
}

// Only decodes 8-bit, non-interlaced RGBA PNGs for these round trips.
function decodePngForTest(png) {
  assert.deepEqual([...png.subarray(0, 8)], [137, 80, 78, 71, 13, 10, 26, 10]);
  let offset = 8;
  const chunks = [];
  const compressed = [];
  let width, height;
  while (offset < png.length) {
    const size = png.readUInt32BE(offset);
    const end = offset + 8 + size;
    const type = png.toString("ascii", offset + 4, offset + 8);
    const data = png.subarray(offset + 8, end);
    assert.equal(crc32(png.subarray(offset + 4, end)), png.readUInt32BE(end));
    chunks.push(type);
    if (type === "IHDR") {
      assert.equal(size, 13);
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      assert.deepEqual([...data.subarray(8)], [8, 6, 0, 0, 0]);
    }
    if (type === "IDAT") compressed.push(data);
    if (type === "IEND") assert.equal(size, 0);
    offset = end + 4;
  }
  assert.deepEqual(chunks, ["IHDR", ...compressed.map(() => "IDAT"), "IEND"]);
  assert.ok(compressed.length > 0);
  const stride = width * 4;
  const scanlines = inflateSync(Buffer.concat(compressed), {maxOutputLength: (stride + 1) * height});
  assert.equal(scanlines.length, (stride + 1) * height);

  const pixels = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y++) {
    const row = y * stride;
    const scanline = y * (stride + 1);
    const filter = scanlines[scanline];
    assert.ok(filter <= 4);
    if (filter === 0) {
      scanlines.copy(pixels, row, scanline + 1, scanline + 1 + stride);
      continue;
    }
    for (let x = 0; x < stride; x++) {
      const left = x >= 4 ? pixels[row + x - 4] : 0;
      const above = y > 0 ? pixels[row + x - stride] : 0;
      const upperLeft = y > 0 && x >= 4 ? pixels[row + x - stride - 4] : 0;
      let predictor;
      switch (filter) {
        case 1: predictor = left; break;
        case 2: predictor = above; break;
        case 3: predictor = Math.floor((left + above) / 2); break;
        case 4: predictor = paeth(left, above, upperLeft); break;
      }
      pixels[row + x] = (scanlines[scanline + 1 + x] + predictor) & 255;
    }
  }
  return {width, height, pixels};
}

function pattern(width, height) {
  const pixels = Buffer.alloc(width * height * 4);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const offset = (y * width + x) * 4;
      pixels[offset] = x & 255;
      pixels[offset + 1] = y & 255;
      pixels[offset + 2] = (x ^ y) & 255;
      pixels[offset + 3] = (x + y) & 255;
    }
  }
  return pixels;
}

for (const [name, width, height] of [["FHD", 1920, 1080], ["QHD", 2560, 1440]]) {
  for (const [kind, makePixels] of [["random", (w, h) => randomBytes(w * h * 4)], ["pattern", pattern]]) {
    test(`${name} ${kind} pixels round trip byte for byte`, () => {
      const pixels = makePixels(width, height);
      const original = Buffer.from(pixels);
      const png = encodeFramePng({width, height, pixels, format: "rgba"});
      assert.deepEqual(decodePngForTest(png), {width, height, pixels: original});
      assert.deepEqual(pixels, original);
    });
  }
}

for (const [width, height] of [[1, 1], [3840, 2160], [2160, 3840]]) {
  test(`${width}×${height} boundary round trip`, () => {
    const pixels = pattern(width, height);
    const png = encodeFramePng({width, height, pixels, format: "rgba"});
    assert.deepEqual(decodePngForTest(png), {width, height, pixels});
  });
}

test("BGRA and RGBA represent identical pixels, including RGB under zero alpha", () => {
  const bytes = Uint8Array.of(99, 3, 2, 1, 0, 30, 20, 10, 123, 99);
  const frame = {width: 2, height: 1};
  const rgba = Buffer.from([1, 2, 3, 0, 10, 20, 30, 123]);
  const bgraPng = encodeFramePng({...frame, pixels: bytes.subarray(1, 9), format: "bgra"});
  const rgbaPng = encodeFramePng({...frame, pixels: rgba, format: "rgba"});
  assert.deepEqual(bgraPng, rgbaPng);
  assert.deepEqual(decodePngForTest(bgraPng), {...frame, pixels: rgba});
  assert.deepEqual([...bytes], [99, 3, 2, 1, 0, 30, 20, 10, 123, 99]);
});

test("encoding the same frame twice produces identical PNG bytes", () => {
  const frame = {width: 32, height: 16, pixels: randomBytes(32 * 16 * 4), format: "rgba"};
  assert.deepEqual(encodeFramePng(frame), encodeFramePng(frame));
});

const single = {width: 1, height: 1, pixels: Buffer.from([1, 2, 3, 4]), format: "rgba"};
const fixedError = code => ({code, message: code});

test("invalid dimensions fail with a fixed error code", () => {
  for (const value of [0, -1, 1.5, NaN, Infinity, "1", undefined]) {
    for (const field of ["width", "height"]) {
      assert.throws(() => encodeFramePng({...single, [field]: value}), fixedError("BAD_DIMENSIONS"));
    }
  }
});

test("axis and pixel limits reject oversized frames before inspecting pixels", () => {
  for (const [width, height] of [[3841, 1], [1, 3841], [3840, 2161], [1e9, 1e9]]) {
    const frame = {...single, width, height, get pixels() { assert.fail("pixels accessed"); }};
    assert.throws(() => encodeFramePng(frame), fixedError("BAD_DIMENSIONS"));
  }
});

test("invalid pixel types and lengths fail with a fixed error code", () => {
  for (const pixels of [null, undefined, [1, 2, 3, 4], new Uint16Array(4), "abcd",
    Buffer.alloc(3), Buffer.alloc(5)]) {
    assert.throws(() => encodeFramePng({...single, pixels}), fixedError("BAD_PIXELS"));
  }
});

test("invalid formats fail with a fixed error code", () => {
  for (const format of ["RGB", "RGBA", "argb", undefined, null]) {
    assert.throws(() => encodeFramePng({...single, format}), fixedError("BAD_FORMAT"));
  }
});

test("frame metadata uses browser capture keys and hashes the encoded PNG", () => {
  const png = encodeFramePng(single);
  const capturedAt = Date.UTC(2026, 11, 12, 1, 2, 3);
  assert.deepEqual(describeFrame(png, {
    width: 1, height: 1, capturedAt, revision: 37, session: "internal-binding"
  }), {
    width: 1, height: 1, bytes: png.length, sha256: createHash("sha256").update(png).digest("hex"),
    mime_type: "image/png", captured_at: "2026-12-12T01:02:03.000Z", source: "rdp", revision: 37
  });
});
