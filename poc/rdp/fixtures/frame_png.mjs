import {createHash} from "node:crypto";
import {crc32, deflateSync} from "node:zlib";

const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
const maxDimension = 3840;
const maxPixels = 3840 * 2160;

function pngChunk(type, data) {
  const chunk = Buffer.alloc(data.length + 12);
  chunk.writeUInt32BE(data.length, 0);
  chunk.write(type, 4, 4, "ascii");
  data.copy(chunk, 8);
  chunk.writeUInt32BE(crc32(chunk.subarray(4, -4)), chunk.length - 4);
  return chunk;
}

export function encodeFramePng(frame) {
  const {width, height, format} = frame ?? {};
  if (!Number.isInteger(width) || !Number.isInteger(height) ||
      width < 1 || height < 1 || width > maxDimension || height > maxDimension ||
      width * height > maxPixels) {
    throw Object.assign(new Error("BAD_DIMENSIONS"), {code: "BAD_DIMENSIONS"});
  }
  if (format !== "rgba" && format !== "bgra") {
    throw Object.assign(new Error("BAD_FORMAT"), {code: "BAD_FORMAT"});
  }
  const {pixels} = frame;
  if (!(pixels instanceof Uint8Array) || pixels.length !== width * height * 4) {
    throw Object.assign(new Error("BAD_PIXELS"), {code: "BAD_PIXELS"});
  }

  const stride = width * 4;
  const scanlines = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    const source = y * stride;
    const dest = y * (stride + 1) + 1; // Zero before each row selects PNG filter None.
    if (format === "rgba") {
      scanlines.set(pixels.subarray(source, source + stride), dest);
      continue;
    }
    for (let x = 0; x < stride; x += 4) {
      scanlines[dest + x] = pixels[source + x + 2];
      scanlines[dest + x + 1] = pixels[source + x + 1];
      scanlines[dest + x + 2] = pixels[source + x];
      scanlines[dest + x + 3] = pixels[source + x + 3];
    }
  }

  const header = Buffer.alloc(13);
  header.writeUInt32BE(width, 0);
  header.writeUInt32BE(height, 4);
  header[8] = 8;
  // RGBA preserves every alpha byte and the RGB values even under zero alpha.
  header[9] = 6;

  return Buffer.concat([
    signature,
    pngChunk("IHDR", header),
    pngChunk("IDAT", deflateSync(scanlines)),
    pngChunk("IEND", Buffer.alloc(0))
  ]);
}

// Session ownership belongs to the binding-scoped Artifact store.
export function describeFrame(png, {width, height, capturedAt, revision}) {
  return {
    width,
    height,
    bytes: png.length,
    sha256: createHash("sha256").update(png).digest("hex"),
    mime_type: "image/png",
    captured_at: new Date(capturedAt).toISOString(),
    source: "rdp",
    revision
  };
}
