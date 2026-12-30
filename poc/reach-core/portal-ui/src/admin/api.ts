import { OperationRefused } from "@datarelay-labs/foundation";

const ROOT = "/native-login/member/api/";
const PORTAL = "/native-login/member/portal/";

/** The server answered, and it did not do what was asked. */
class Failure extends Error {
  constructor(readonly code: string, message: string, readonly hint = "") {
    super(message);
  }
}

/** The question went out and no answer came: whether it was done is not known. */
export class Lost extends Error {}

/** Asks the person for the password again. Null when they do not want to give it. */
type Ask = (problem: string) => Promise<string | null>;
let ask: Ask = async () => null;
export function whenPasswordNeeded(handler: Ask) {
  ask = handler;
}

/** How long an answer may take. A change that ends sessions waits for them. */
const READ_MS = 30_000, WRITE_MS = 60_000;
type Reply = { status: number; value: any };

/** One question to the server. Null when no answer of Reach came: nothing, too late, cut off, or something else than Reach's. */
async function once(path: string, body: unknown, id: string, within: number): Promise<Reply | null> {
  const stop = new AbortController();
  const timer = setTimeout(() => stop.abort(), within);
  try {
    const reply = await fetch(ROOT + path, {
      method: body === undefined ? "GET" : "POST",
      credentials: "same-origin",
      cache: "no-store",
      signal: stop.signal,
      // Reach moved: its former address leads on, and this page belongs to the former one.
      redirect: "manual",
      ...(body === undefined ? {} : { headers: { "content-type": "application/json", ...(id ? { "x-reach-request": id } : {}) }, body: JSON.stringify(body) }),
    });
    if (reply.type === "opaqueredirect") return { status: 0, value: null };
    // Reach never answers with these. They are of something in front of it, which does not know what became of a change.
    if (reply.status === 502 || reply.status === 504) return null;
    const value: any = await reply.json();
    const known = value !== null && typeof value === "object" && (reply.ok || typeof value.error === "string");
    return known ? { status: reply.status, value } : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * What became of a change whose answer did not come. The server keeps the outcome of each for a while. One it does not know has
 * not arrived, and after this question it is refused when it still does: then it is certain that nothing was changed.
 */
async function became(id: string, sent: number): Promise<Reply | null> {
  const until = Date.now() + WRITE_MS;
  for (let failures = 0; failures < 4 && Date.now() < until;) {
    const told = await once("outcome", { id, age: Math.ceil(performance.now() - sent) }, "", 10_000);
    if (told?.status === 200 && told.value.state === "done") return { status: told.value.status, value: told.value.answer };
    if (told?.status === 200 && told.value.state === "never")
      return { status: 503, value: { error: "NOT_SENT", message: "This did not reach Reach. Nothing was changed. Try again." } };
    if (told?.status === 200 && told.value.state === "unknown") return null;
    if (!(told?.status === 200 && told.value.state === "running")) failures += 1;
    await new Promise((resolve) => setTimeout(resolve, 1500));
  }
  return null;
}

async function send(path: string, body?: unknown): Promise<unknown> {
  const id = crypto.randomUUID(), sent = performance.now();
  const reply = (await once(path, body, id, body === undefined ? READ_MS : WRITE_MS)) ?? (body === undefined ? null : await became(id, sent));
  if (!reply) {
    throw new Lost(body === undefined ? "Reach did not answer. Look at the page again in a moment."
      : "Reach did not answer, so it is not known whether this was done. Look at the page again before you repeat it.");
  }
  const { value } = reply;
  if (reply.status === 0) throw new Error("Reach is at another address now.");
  if (reply.status >= 200 && reply.status < 300) return value;
  const code = typeof value?.error === "string" ? value.error : "";
  if (code === "SIGNED_OUT" || code === "PASSWORD_NEEDED") {
    location.assign(code === "SIGNED_OUT" ? location.pathname : PORTAL + "password");
    // The page is left, so nothing more is said here.
    return new Promise(() => undefined);
  }
  throw new Failure(code, typeof value?.message === "string" ? value.message : `Reach answered with status ${reply.status}.`,
    typeof value?.hint === "string" ? value.hint : "");
}

/** Codes that say that nothing was changed. */
const REFUSED = new Set(["RISK", "NOT_SENT", "INVALID", "FORBIDDEN", "WRONG_PASSWORD", "STALE", "REFUSED", "PAUSED", "NOT_OFFERED", "OUTSIDE", "NAME_OUTSIDE", "NETWORK_OUTSIDE", "CERTIFICATE_OUTSIDE"]);
/** A refusal the shared pages know as one, with the code for Reach's own pages. */
class Refused extends OperationRefused {
  constructor(readonly code: string, message: string, readonly hint = "") {
    super(message);
  }
}
const told = (cause: unknown) =>
  cause instanceof Failure && REFUSED.has(cause.code) ? new Refused(cause.code, cause.message, cause.hint) : cause;

/** The page showed an older state than the one the server has now. */
export const isStale = (cause: unknown) => cause instanceof Refused && cause.code === "STALE";

/** The address of a desktop that lies in no allowed network, or null when it was refused for something else. */
export const outside = (cause: unknown) => (cause instanceof Refused && cause.code === "OUTSIDE" ? cause.hint : null);

/** What of an application is not allowed yet, and the value that has to be allowed. */
export type Barred = { part: "NAME_OUTSIDE" | "NETWORK_OUTSIDE" | "CERTIFICATE_OUTSIDE"; value: string };
export const barred = (cause: unknown): Barred | null =>
  cause instanceof Refused && (cause.code === "NAME_OUTSIDE" || cause.code === "NETWORK_OUTSIDE" || cause.code === "CERTIFICATE_OUTSIDE") ? { part: cause.code, value: cause.hint } : null;

export async function read<T>(path: string): Promise<T> {
  return (await send(path)) as T;
}

/** Changes something. What needs the password again asks for it, once, and is then sent again. */
export async function write<T>(path: string, body: unknown): Promise<T> {
  try {
    try {
      return (await send(path, body)) as T;
    } catch (cause) {
      if (!(cause instanceof Failure && cause.code === "CONFIRM_PASSWORD")) throw cause;
    }
    await confirmed();
    return (await send(path, body)) as T;
  } catch (cause) {
    throw told(cause);
  }
}

async function confirmed() {
  let problem = "";
  for (;;) {
    const password = await ask(problem);
    if (password === null) throw new OperationRefused("Nothing was changed, because you did not confirm it with your password.");
    try {
      await send("confirm", { password });
      return;
    } catch (cause) {
      if (!(cause instanceof Failure && cause.code === "WRONG_PASSWORD")) throw cause;
      problem = cause.message;
    }
  }
}

export const words = (cause: unknown) => (cause instanceof Error ? cause.message : "This did not work.");
