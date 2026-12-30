// Exercise the unchanged Express router through Node's HTTP parser over an in-memory duplex.
import {createRequire} from "node:module";
import {createServer} from "node:http";
import {Duplex} from "node:stream";
import {createHash} from "node:crypto";
import {writeFileSync} from "node:fs";
import {createNativeHumanChannel} from "../../mcp/native_human_channel.mjs";

export async function viewerVectors() {
  const require = createRequire(new URL("../../mcp/native_human_channel.mjs", import.meta.url));
  const express = require("express");
  const origin = "https://fixture.invalid";
  const owner = "owner-a";
  const abort = new AbortController();
  const channel = createNativeHumanChannel({
    origin, authorizeOwner: req => req.get("x-fixture-owner"),
    continueUrl: "/connection",
  });
  let ready = false;
  let issue = true;
  const page = {viewportSize: () => ({width: 640, height: 480}), setViewportSize: async () => {}, keyboard: {press: async () => {}}};
  const lease = channel.attach({
    owner, signal: abort.signal, returnControl: async () => true,
    ready: async () => ready, loadIssue: () => issue,
    page,
  });
  const app = express();
  app.use("/native-login", channel.router);
  const server = createServer(app);
  const vectors = [];
  const sha = bytes => createHash("sha256").update(bytes).digest("hex");
  const selectedHeaders = [
    "cache-control", "referrer-policy", "x-content-type-options", "content-security-policy",
    "content-type", "content-length", "etag", "x-isoc-login-load", "x-isoc-login-retry", "location", "x-accel-buffering", "x-isoc-viewer-stream",
  ];

  async function record(method, path, headers, body = null, target = "own", firstFrame = false) {
    const id = target === "unknown" ? "00000000-0000-4000-8000-000000000000" : lease.id;
    const input = {
      host: "fixture.invalid", connection: "close", ...headers,
      ...(body === null ? {} : {"content-length": Buffer.byteLength(body)}),
    };
    const response = await new Promise((resolve, reject) => {
      const chunks = [];
      const socket = new Duplex({
        read() {},
        write(chunk, _encoding, done) {
          chunks.push(Buffer.from(chunk));
          done();
          if (!firstFrame) return;
          const bytes = Buffer.concat(chunks);
          const headerEnd = bytes.indexOf("\r\n\r\n");
          if (headerEnd < 0) return;
          const start = headerEnd + 4;
          const lineEnd = bytes.indexOf("\r\n", start);
          if (lineEnd < 0) return;
          const length = Number.parseInt(bytes.subarray(start, lineEnd).toString(), 16);
          const frame = bytes.subarray(lineEnd + 2, lineEnd + 2 + length);
          if (length > 0 && frame.length === length) {
            resolve(Buffer.concat([bytes.subarray(0, start), frame]));
            socket.destroy();
          }
        },
        final(done) { resolve(Buffer.concat(chunks)); done(); },
      });
      socket.on("error", reject);
      server.emit("connection", socket);
      socket.push(`${method} /native-login/${id}${path} HTTP/1.1\r\n` +
        Object.entries(input).map(([key, value]) => `${key}: ${value}\r\n`).join("") + "\r\n" + (body ?? ""));
    });
    const split = response.indexOf("\r\n\r\n");
    const [line, ...headerLines] = response.subarray(0, split).toString().split("\r\n");
    const allHeaders = Object.fromEntries(headerLines.map(line => {
      const split = line.indexOf(":");
      return [line.slice(0, split).toLowerCase(), line.slice(split + 1).trim()];
    }));
    const responseHeaders = Object.fromEntries(selectedHeaders.filter(key => key in allHeaders).map(key => [
      key, key === "x-isoc-viewer-stream" ? "{stream}" : allHeaders[key].replaceAll(lease.id, "{id}"),
    ]));
    const bytes = response.subarray(split + 4);
    vectors.push({
      method, path, target, headers, body, ready, issue, ...(firstFrame ? {firstFrame} : {}),
      status: Number(line.split(" ")[1]), responseHeaders,
      bodySha256: responseHeaders.location ? null : sha(bytes),
    });
  }

  try {
    for (const route of ["/", "/view.js", "/view.css", "/favicon.svg", "/ready", "/tabs", "/stream"]) {
      await record("GET", route, {});
      await record("GET", route, {"x-fixture-owner": "owner-b"});
      await record("GET", route, {"x-fixture-owner": owner}, null, "unknown");
    }
    for (const route of ["/painted", "/switch", "/viewport", "/input", "/return", "/cancel"]) {
      const json = {"content-type": "application/json"};
      await record("POST", route, {origin, ...json}, "{}");
      await record("POST", route, {origin, "x-fixture-owner": "owner-b", ...json}, "{}");
      await record("POST", route, {origin, "x-fixture-owner": owner, ...json}, "{}", "unknown");
      await record("POST", route, {origin: "https://foreign.invalid", "x-fixture-owner": owner, ...json}, "{}");
      await record("POST", route, {origin, "x-fixture-owner": owner, ...json}, '{"fixture":"synthetic-credential"');
      await record("POST", route, {origin, "x-fixture-owner": owner, ...json}, JSON.stringify({fixture: "x".repeat(12288)}));
      await record("POST", route, {origin, "x-fixture-owner": owner, ...json}, "{}");
    }
    for (const route of ["", "/", "/view.js", "/view.css", "/favicon.svg", "/ready", "/tabs", "/stream"]) {
      await record("GET", route, {"x-fixture-owner": owner});
    }
    for (const route of ["/ready", "/tabs", "/stream"]) {
      await record("GET", route, {"x-fixture-owner": owner, "sec-fetch-site": "same-site"});
    }
    await record("GET", "/stream", {"x-fixture-owner": owner, origin: "https://foreign.invalid"});
    issue = "retry:3";
    await record("GET", "/ready", {"x-fixture-owner": owner});
    issue = "retry:10";
    await record("GET", "/ready", {"x-fixture-owner": owner});
    ready = true;
    // The real driver coalesces and caches non-fresh readiness for one second.
    await new Promise(resolve => setTimeout(resolve, 1100));
    await record("GET", "/ready", {"x-fixture-owner": owner});
    page.screencast = {
      start: async ({onFrame}) => onFrame({data:Buffer.from([0xff,0xd8,0xff,0xd9]), viewportWidth:640, viewportHeight:480}),
      stop: async () => {},
    };
    await record("GET", "/stream", {"x-fixture-owner": owner}, null, "own", true);
    const controls = {origin, "x-fixture-owner": owner, "content-type":"application/json"};
    await record("POST", "/input", controls, JSON.stringify({kind:"key",key:"Enter"}));
    await record("POST", "/viewport", controls, JSON.stringify({width:640,height:480}));
    await record("POST", "/return", controls, "{}");
    await record("POST", "/input", controls, JSON.stringify({kind:"key",key:"Enter"}));
  } finally {
    abort.abort();
    await channel.close();
  }
  const fixture = JSON.stringify(vectors, (key, value) =>
    key === "body" && typeof value === "string" && value.length > 12288 ? {repeat: 12288} : value, 2) + "\n";
  return fixture;
}

if (import.meta.main) {
  const data = await viewerVectors();
  if (process.argv.includes("--write")) {
    writeFileSync(new URL("./viewer_vectors.json", import.meta.url), data);
  } else {
    process.stdout.write(data);
  }
}
