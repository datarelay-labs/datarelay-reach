/** What somebody entered for a desktop, while they are on the page that allows its network. It stays in this tab. */
export type Draft = {
  /** The desktop that is being changed; none for a new one. */
  id?: string;
  name: string; host: string; port: string;
  /** The address no network had. */
  outside: string;
};
const KEY = "reach.desktop-draft";
/** It is for the step to the networks and back, not for another day. */
const LASTS_MS = 30 * 60_000;
/** Whose page this is. What somebody else entered in this tab is not shown to them. */
let whose = "";
export function draftsOf(person: string | undefined) {
  whose = person ?? "";
  // A page without a person is one of the sign-in: whoever comes next starts without a draft.
  if (!whose || !draft()) keep(null);
}
export const NETWORKS = "/native-login/member/portal/administration/desktop-networks";

export function draft(): Draft | null {
  try {
    const kept = JSON.parse(sessionStorage.getItem(KEY) ?? "null");
    return kept && kept.whose === whose && Math.abs(Date.now() - kept.at) < LASTS_MS && [kept.name, kept.host, kept.port, kept.outside].every((v) => typeof v === "string") ? kept : null;
  } catch {
    return null;
  }
}
export function keep(value: Draft | null) {
  try {
    if (value) sessionStorage.setItem(KEY, JSON.stringify({ ...value, whose, at: Date.now() }));
    else sessionStorage.removeItem(KEY);
  } catch { /* Without storage it is entered again. */ }
}
/** Where the desktop is entered. The page finds what was kept by itself. */
export const backTo = (value: Draft) => "/native-login/member/?" + (value.id ? `app=desktop-${encodeURIComponent(value.id)}` : "add=desktop");
