import {captureArtifactLimits} from "../browser/session_artifacts.mjs";
import {describeFrame, encodeFramePng} from "./rdp_frame_evidence.mjs";
import {isFrameRevision} from "./rdp_worker_protocol.mjs";

export function registerRdpFrame({artifacts, frame, pixels = frame?.pixels,
  capturedAt = frame?.capturedAt ?? Date.now(), surface = "rdp"} = {}) {
  if (typeof capturedAt !== "number" && typeof capturedAt !== "string" && !(capturedAt instanceof Date))
    return {status: "BAD_FRAME"};
  const timestamp = new Date(capturedAt).getTime();
  if (!Number.isFinite(timestamp)) return {status: "BAD_FRAME"};

  const {width, height, format, revision} = frame ?? {};
  if (!isFrameRevision(revision)) return {status: "BAD_FRAME"};
  let png;
  try {
    png = encodeFramePng({width, height, format, pixels});
  } catch (error) {
    if (["BAD_DIMENSIONS", "BAD_FORMAT", "BAD_PIXELS"].includes(error.code)) return {status: "BAD_FRAME"};
    throw error;
  }

  const evidence = describeFrame(png, {width, height, capturedAt: timestamp, revision});
  const result = artifacts.storeRdpEvidence(png, surface, evidence);
  if (result.status !== "OK") return result;
  return {
    status: result.status,
    artifact_id: result.data.id,
    ...evidence,
    sha256: result.data.sha256,
    delivery: png.length <= captureArtifactLimits.maxBytes ? "capture" : "file"
  };
}
