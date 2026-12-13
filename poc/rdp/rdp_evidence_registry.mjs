import {captureArtifactLimits} from "../browser/session_artifacts.mjs";
import {withVerifiedFrame} from "./rdp_frame_spool.mjs";
import {isFrameRevision} from "./rdp_worker_protocol.mjs";

export async function registerRdpFrame({artifacts, frame,
  capturedAt = frame?.capturedAt, surface = "rdp"} = {}) {
  if (typeof capturedAt !== "number" && typeof capturedAt !== "string" && !(capturedAt instanceof Date))
    return {status: "BAD_FRAME"};
  const timestamp = new Date(capturedAt).getTime();
  if (!Number.isFinite(timestamp)) return {status: "BAD_FRAME"};

  const {width, height, format, revision, region} = frame ?? {};
  if (format !== "png" || !isFrameRevision(revision)) return {status: "BAD_FRAME"};

  try {
    return await withVerifiedFrame(frame, (png, spool) => {
      const size = png.length;
      const evidence = {
        width: region?.width ?? width, height: region?.height ?? height, bytes: size, sha256: spool.sha256, mime_type: "image/png",
        captured_at: new Date(timestamp).toISOString(), source: "rdp", revision,
        ...(region && {region, desktop_width: width, desktop_height: height})
      };
      // Artifact delivery consumes the original encoded PNG. Control IPC only carries the handle.
      const result = artifacts.storeRdpEvidence(png, surface, evidence);
      if (result.status !== "OK") return result;
      return {
        status: result.status,
        artifact_id: result.data.id,
        ...evidence,
        sha256: result.data.sha256,
        delivery: size <= captureArtifactLimits.maxBytes ? "capture" : "file"
      };
    });
  } catch {
    return {status: "BAD_FRAME"};
  }
}
