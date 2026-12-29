/** What somebody entered for a desktop, while they are on the page that allows its network. It stays in this tab. */
export type Draft = {
  /** The desktop that is being changed; none for a new one. */
  id?: string;
  name: string; host: string; port: string;
  /** The address no network had. */
  outside: string;
};
const KEY = "reach.desktop-draft";
export const NETWORKS = "/native-login/member/portal/administration/desktop-networks";

export function draft(): Draft | null {
  try {
    const kept = JSON.parse(sessionStorage.getItem(KEY) ?? "null");
    return kept && [kept.name, kept.host, kept.port, kept.outside].every((v) => typeof v === "string") ? kept : null;
  } catch {
    return null;
  }
}
export function keep(value: Draft | null) {
  try {
    if (value) sessionStorage.setItem(KEY, JSON.stringify(value));
    else sessionStorage.removeItem(KEY);
  } catch { /* Without storage it is entered again. */ }
}
/** Where the desktop is entered. The page finds what was kept by itself. */
export const backTo = (value: Draft) => "/native-login/member/?" + (value.id ? `app=desktop-${encodeURIComponent(value.id)}` : "add=desktop");
