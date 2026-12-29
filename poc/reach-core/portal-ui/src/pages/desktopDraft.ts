import { draftIn } from "./drafts";

/** What somebody entered for a desktop, while they are on the page that allows its network. */
export type Draft = {
  /** The desktop that is being changed; none for a new one. */
  id?: string;
  name: string; host: string; port: string;
  /** The address no network had. */
  outside: string;
};
export const { keep, draft } = draftIn<Draft>("reach.desktop-draft", ["name", "host", "port", "outside"]);
export const NETWORKS = "/native-login/member/portal/administration/desktop-networks";
/** Where the desktop is entered. The page finds what was kept by itself. */
export const backTo = (value: Draft) => "/native-login/member/?" + (value.id ? `app=desktop-${encodeURIComponent(value.id)}` : "add=desktop");
