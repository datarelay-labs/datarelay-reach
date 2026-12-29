/** It is for the step to an administration page and back, not for another day. */
const LASTS_MS = 30 * 60_000;
/** Whose page this is. What somebody else entered in this tab is not shown to them. */
let whose = "";
const KEYS: string[] = [];

/** What somebody entered in one form, while they are on the page that allows it. It stays in this tab. */
export function draftIn<T extends object>(key: string, texts: (keyof T)[]) {
  KEYS.push(key);
  const keep = (value: T | null) => {
    try {
      if (value && whose) sessionStorage.setItem(key, JSON.stringify({ ...value, whose, at: Date.now() }));
      else sessionStorage.removeItem(key);
    } catch { /* Without storage it is entered again. */ }
  };
  const draft = (): T | null => {
    try {
      const kept = JSON.parse(sessionStorage.getItem(key) ?? "null");
      return whose && kept && kept.whose === whose && Math.abs(Date.now() - kept.at) < LASTS_MS && texts.every((text) => typeof kept[text] === "string") ? kept : null;
    } catch {
      return null;
    }
  };
  return { keep, draft };
}

export function draftsOf(person: string | undefined) {
  whose = person ?? "";
  // A page without a person is one of the sign-in: whoever comes next starts without a draft.
  for (const key of KEYS) {
    try {
      const kept = JSON.parse(sessionStorage.getItem(key) ?? "null");
      if (!whose || kept?.whose !== whose || Math.abs(Date.now() - kept.at) >= LASTS_MS) sessionStorage.removeItem(key);
    } catch {
      try { sessionStorage.removeItem(key); } catch { /* There is no storage. */ }
    }
  }
}
