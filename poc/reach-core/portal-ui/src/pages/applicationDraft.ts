import type { Barred } from "../admin/api";
import { draftIn } from "./drafts";

/** What somebody entered for an application, while they are on the page that allows it, and what was in the way. */
export type ApplicationDraft = Barred & { kind: string; address: string; account: string; name: string };
export const { keep: keepApplication, draft: applicationDraft } =
  draftIn<ApplicationDraft>("reach.application-draft", ["part", "value", "kind", "address", "account", "name"]);
export const ACCESS = "/native-login/member/portal/administration/application-access";
export const backToApplication = "/native-login/member/?add=application";
