// Token endpoint admission control.
//
// The MCP SDK limits POST /token to 50 requests per 15 minutes per remote address, before it knows who is calling.
// Behind the production proxy every request reaches the gateway from 127.0.0.1 (the proxy blanks X-Forwarded-For on
// purpose, and this gateway never trusts forwarded headers), so that one bucket was shared by every user and every
// OAuth connection of the service. A client that refreshes before each tool call spent the whole bucket in about
// fifty calls, and the SDK then answered every caller with HTTP 429 until the window ended.
//
// This guard replaces that limit rather than removing it. Requests are charged to what the gateway itself can verify:
//   connection      a refresh token the provider issued to a live grant: charged to that one connection only, in a
//                   map that only a live grant can create a key in, so credential-less traffic can neither fill it
//                   nor lower any connection's allowance;
//   login           authorization-code exchanges: their own service-wide bucket, so dead-token refresh traffic can
//                   never starve a user who is signing in;
//   client          a refresh request that names a client_id but carries no live token (unknown, replayed, forged or
//                   expired tokens): charged to that client_id with a small allowance;
//   unauthenticated every request without a live token, except login exchanges: one bounded service-wide bucket,
//                   checked first, so a flood of invalid requests stops allocating keys as soon as it is refused.
// Rotation, replay detection and grant revocation remain the provider's own checks; this guard only admits or delays a
// request, it never accepts one.
import express from "express";

const WINDOW_MS = 15 * 60 * 1000;
export const tokenLimits = Object.freeze({
  windowMs: WINDOW_MS,
  // A client may refresh before every tool call. 600 per window is about one request every 1.5 seconds per connection,
  // twelve times the SDK default for a single connection.
  connection: 600,
  login: 120,
  client: 30,
  unauthenticated: 120,
  // Bound on distinct client keys held in memory. The unauthenticated bucket is charged first, so at most
  // `unauthenticated` client keys can be created per window; this is a second, independent bound.
  maxClientKeys: 4096
});

const text = value => typeof value === "string" && value.length <= 2048 ? value : "";
const secondsUntil = (resetAt, now) => Math.max(1, Math.ceil((resetAt - now) / 1000));

export function createTokenRateGuard({ connectionOf, clock = Date.now, limits = {}, onDiagnostic = () => {} } = {}) {
  if (typeof connectionOf !== "function") throw new TypeError("connectionOf is required");
  const policy = Object.freeze({ ...tokenLimits, ...limits });
  const connections = new Map();
  const clients = new Map();
  const services = new Map();
  let lastSweep = 0;

  function sweep(now) {
    if (now - lastSweep < 1000 && clients.size < policy.maxClientKeys) return;
    lastSweep = now;
    for (const map of [connections, clients, services]) for (const [key, bucket] of map) if (bucket.resetAt <= now) map.delete(key);
  }
  // A bucket is a fixed window that starts at its first request, so Retry-After is the exact time until it resets.
  function charge(map, key, limit, now, { bounded = false } = {}) {
    sweep(now);
    let bucket = map.get(key);
    if ((bucket === undefined || bucket.resetAt <= now) && bounded && map.size >= policy.maxClientKeys) {
      key = "*overflow";
      bucket = map.get(key);
    }
    if (bucket === undefined || bucket.resetAt <= now) {
      bucket = { count: 0, resetAt: now + policy.windowMs };
      map.set(key, bucket);
    }
    bucket.count++;
    return { limit, remaining: Math.max(0, limit - bucket.count), resetAt: bucket.resetAt, exceeded: bucket.count > limit };
  }

  const parse = express.urlencoded({ extended: false, limit: "16kb" });
  function tokenRateGuard(req, res, next) {
    if (req.method !== "POST") return next();
    parse(req, res, parseError => {
      try {
        const now = clock();
        const body = parseError ? {} : req.body ?? {};
        const clientId = text(body.client_id) || (text(req.headers.authorization).startsWith("Basic ") ? "basic:" + text(req.headers.authorization).slice(6, 70) : "");
        const grantType = text(body.grant_type);
        let connection = null;
        if (!parseError && grantType === "refresh_token") {
          try { connection = connectionOf(text(body.refresh_token), clientId) || null; } catch { connection = null; }
        }
        let verdicts;
        if (connection) verdicts = [["connection", charge(connections, connection, policy.connection, now)]];
        else if (!parseError && grantType === "authorization_code") verdicts = [["login", charge(services, "login", policy.login, now)]];
        else {
          const service = charge(services, "unauthenticated", policy.unauthenticated, now);
          verdicts = [["unauthenticated", service]];
          // A refused request never allocates a client key.
          if (!service.exceeded && !parseError) verdicts.unshift(["client", charge(clients, clientId, policy.client, now, { bounded: true })]);
        }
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
        const who = { connection: "connection", login: "service (sign-in exchanges)", client: "client" }[scope] ?? "service (requests without a valid refresh token)";
        res.status(429).json({
          error: "too_many_requests",
          error_description: `Token request limit reached for this ${who}. Retry after ${retryAfter} seconds.`,
          limit_scope: scope,
          limit: verdict.limit,
          window_seconds: policy.windowMs / 1000,
          retry_after_seconds: retryAfter
        });
      } catch (error) {
        next(error);
      }
    });
  }
  // Sizes only, for tests and diagnostics: no key, token or id is exposed.
  tokenRateGuard.stats = () => ({ connections: connections.size, clients: clients.size, services: services.size });
  return tokenRateGuard;
}
