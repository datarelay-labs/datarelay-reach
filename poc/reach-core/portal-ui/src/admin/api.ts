import { OperationRefused } from "@datarelay-labs/foundation";

const ROOT = "/native-login/member/api/";
const PORTAL = "/native-login/member/portal/";

/** The server answered, and it did not do what was asked. */
class Failure extends Error {
  constructor(readonly code: string, message: string) {
    super(message);
  }
}

/** Asks the person for the password again. Null when they do not want to give it. */
type Ask = (problem: string) => Promise<string | null>;
let ask: Ask = async () => null;
export function whenPasswordNeeded(handler: Ask) {
  ask = handler;
}

async function send(path: string, body?: unknown): Promise<unknown> {
  let reply: Response;
  try {
    reply = await fetch(ROOT + path, {
      method: body === undefined ? "GET" : "POST",
      credentials: "same-origin",
      cache: "no-store",
      // Reach moved: its former address leads on, and this page belongs to the former one.
      redirect: "manual",
      ...(body === undefined ? {} : { headers: { "content-type": "application/json" }, body: JSON.stringify(body) }),
    });
  } catch {
    throw new Error("Reach did not answer. Look at the page again in a moment.");
  }
  if (reply.type === "opaqueredirect") throw new Error("Reach is at another address now.");
  const value: any = await reply.json().catch(() => null);
  if (reply.ok && value !== null) return value;
  const code = typeof value?.error === "string" ? value.error : "";
  if (code === "SIGNED_OUT" || code === "PASSWORD_NEEDED") {
    location.assign(code === "SIGNED_OUT" ? location.pathname : PORTAL + "password");
    // The page is left, so nothing more is said here.
    return new Promise(() => undefined);
  }
  throw new Failure(code, typeof value?.message === "string" ? value.message : `Reach answered with status ${reply.status}.`);
}

/** Codes that say that nothing was changed. */
const REFUSED = new Set(["INVALID", "FORBIDDEN", "WRONG_PASSWORD", "STALE", "REFUSED", "PAUSED", "NOT_OFFERED"]);
const told = (cause: unknown) =>
  cause instanceof Failure && REFUSED.has(cause.code) ? new OperationRefused(cause.message) : cause;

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
