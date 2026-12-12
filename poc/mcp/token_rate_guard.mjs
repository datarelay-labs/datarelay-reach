// Token endpoint admission control.
//
// The MCP SDK limits POST /token to 50 requests per 15 minutes per remote address, before it knows who is calling.
// Behind the production proxy every request reaches the gateway from 127.0.0.1 (the proxy blanks X-Forwarded-For on
// purpose, and this gateway never trusts forwarded headers), so that one bucket was shared by every user and every
// OAuth connection of the service. A client that refreshes before each tool call spent the whole bucket in about
// fifty calls, and the SDK then answered every caller with HTTP 429 until the window ended.
//
// This guard replaces that limit rather than removing it. Requests are charged to what the gateway itself can verify:
//   connection      a refresh token the provider issued to a live grant: charged to that one connection, so no other
//                   connection or user can use up its allowance and it cannot use up theirs;
//   client          anything else that names a client_id (unknown, replayed, forged or expired tokens, authorization
//                   code exchanges): charged to that client_id, with a smaller allowance;
//   unauthenticated every such request, in one bounded service-wide bucket, so a flood of invalid requests with
//                   rotating client ids stays bounded and can never be charged to a connection.
// A request that carries no live connection credential can only spend the client and unauthenticated allowances, so
// an abuser who holds no valid token cannot lower the allowance of any connection. Rotation, replay detection and
// grant revocation remain the provider's own checks; this guard only admits or delays requests, it never accepts one.
import express from "express";

const WINDOW_MS = 15 * 60 * 1000;
export const tokenLimits = Object.freeze({
  windowMs: WINDOW_MS,
  // A client may refresh before every tool call. 600 per window is about one request every 1.5 seconds per connection,
  // twelve times the SDK default for a single connection.
  connection: 600,
  client: 30,
  unauthenticated: 120,
  // Bound on distinct keys held in memory; beyond it new keys share one overflow bucket that is itself charged.
  maxKeys: 4096
});

const text = value => typeof value === "string" && value.length <= 2048 ? value : "";
const secondsUntil = (resetAt, now) => Math.max(1, Math.ceil((resetAt - now) / 1000));

export function createTokenRateGuard({ connectionOf, clock = Date.now, limits = {}, onDiagnostic = () => {} } = {}) {
  if (typeof connectionOf !== "function") throw new TypeError("connectionOf is required");
  const policy = Object.freeze({ ...tokenLimits, ...limits });
  const buckets = new Map();
  let lastSweep = 0;

  function sweep(now) {
    if (now - lastSweep < 1000 && buckets.size < policy.maxKeys) return;
    lastSweep = now;
    for (const [key, bucket] of buckets) if (bucket.resetAt <= now) buckets.delete(key);
  }
  // A bucket is a fixed window that starts at its first request, so Retry-After is the exact time until it resets.
  function charge(key, limit, now) {
    sweep(now);
    let bucket = buckets.get(key);
    if (bucket === undefined && buckets.size >= policy.maxKeys) {
      key = "overflow:" + key.split(":")[0];
      bucket = buckets.get(key);
    }
    if (bucket === undefined || bucket.resetAt <= now) {
      bucket = { count: 0, resetAt: now + policy.windowMs };
      buckets.set(key, bucket);
    }
    bucket.count++;
    return { limit, remaining: Math.max(0, limit - bucket.count), resetAt: bucket.resetAt, exceeded: bucket.count > limit };
  }

  const parse = express.urlencoded({ extended: false, limit: "16kb" });
  return function tokenRateGuard(req, res, next) {
    if (req.method !== "POST") return next();
    parse(req, res, error => {
      if (error) return next();
      const body = req.body ?? {};
      const clientId = text(body.client_id) || (text(req.headers.authorization).startsWith("Basic ") ? "basic:" + text(req.headers.authorization).slice(6, 70) : "");
      const connection = body.grant_type === "refresh_token" ? connectionOf(text(body.refresh_token), clientId) : null;
      const now = clock();
      const verdicts = connection
        ? [["connection", charge("connection:" + connection, policy.connection, now)]]
        : [["client", charge("client:" + clientId, policy.client, now)], ["unauthenticated", charge("unauthenticated:*", policy.unauthenticated, now)]];
      const refused = verdicts.find(([, verdict]) => verdict.exceeded);
      const shown = refused?.[1] ?? verdicts[0][1];
      res.setHeader("RateLimit-Limit", String(shown.limit));
      res.setHeader("RateLimit-Remaining", String(shown.remaining));
      res.setHeader("RateLimit-Reset", String(secondsUntil(shown.resetAt, now)));
      if (!refused) return next();
      const [scope, verdict] = refused;
      const retryAfter = secondsUntil(verdict.resetAt, now);
      // Only a fixed vocabulary and numbers: no token, client id or connection id appears in the answer or the journal.
      try { onDiagnostic({ kind: "oauth_token_limit", scope, limit: verdict.limit, window_seconds: policy.windowMs / 1000, retry_after_seconds: retryAfter }); } catch { /* diagnostics never change the answer */ }
      res.setHeader("Retry-After", String(retryAfter));
      res.setHeader("Cache-Control", "no-store");
      res.status(429).json({
        error: "too_many_requests",
        error_description: `Token request limit reached for this ${scope === "connection" ? "connection" : scope === "client" ? "client" : "service (requests without a valid refresh token)"}. Retry after ${retryAfter} seconds.`,
        limit_scope: scope,
        limit: verdict.limit,
        window_seconds: policy.windowMs / 1000,
        retry_after_seconds: retryAfter
      });
    });
  };
}
