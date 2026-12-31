import schema from "../model.schema.json";
import type { ProductNavigationItem } from "@datarelay-labs/foundation";
type Tone = "info" | "success" | "warning" | "critical";
export type Post = {
  note?: string;
  action: string;
  method: "post";
  fields: { name: string; value: string }[];
  inputs?: {
    name: string;
    label: string;
    value?: string;
    required?: boolean;
  }[];
  confirm?: { name: "confirm"; label: string };
  submit: { label: string; variant: "primary" | "secondary" | "danger" };
  dangerous?: boolean;
};
/** What the person calls the connection of an AI client. */
type Client = string;
export type Work = {
  id: string;
  label: string;
  generation: number;
  created_ms: number;
  last_used_ms: number;
  client?: Client;
};
export type DesktopSession = {
  login_generation?: string;
  created_ms: number;
  client?: Client;
  work_label: string;
  work_id: string;
  state: string;
  control: string;
  login?: "link_pending" | "form_open";
};
export type ConnectionState = {
  status: "connected" | "ready" | "action_required" | "expired" | "unavailable";
  reason: string;
  next_action: string;
  progress?: "Saving sign-in" | "Link issued" | "Form open" | "Connecting" | "Authenticating";
  target_auth: { evidence: string; control_owner: string; save_phase: string; scope: string };
};
export type Connection = ConnectionState & {
  kind: "browser" | "rdp" | "native_api";
  /** What the state is called: a sign-in, a desktop and a set of functions are not in the same states. */
  label: string;
  registration: { id: string; alias: string; reference: string };
  ai_access: string;
  works: (ConnectionState & { id: string; generation: string; label: string; state_label: string; client?: Client; last_used_ms?: number })[];
  impacts: Partial<Record<"remove" | "disconnect" | "close" | "login" | "desktop" | "writes", string>>;
};
export type Block = {
  connection?: Connection;
  work?: Work;
  browsers?: { site: string; control: string; native: string }[];
  account?: string;
  sessions?: DesktopSession[];
  title: string;
  lines: string[];
  auth?: string;
  kind?: "Web application" | "DP" | "Desktop target";
  engines?: string;
  grant?: {
    client: string;
    /** What kind of AI client it is, by its registered callback host. */
    kind?: "Claude" | "ChatGPT" | "Unrecognized client";
    id: string;
    callback: string;
    created?: string;
    last_used?: string;
    scope: string;
    expires: string;
  };
  evidence?: {
    client?: string;
    label?: string;
    page?: string;
    filename: string;
    /** When the file was made. */
    at: string;
    kind: string;
    sha: string;
    bytes: string;
    source: string;
    work: string;
    expires: string;
    quota?: [number, number, number, number];
    retention: "Kept" | "Temporary";
  };
  badge?: { label: string; tone: Tone };
  links?: { label: string; path: string }[];
  forms?: Post[];
};
export type Task = {
  id: string;
  label: string;
  description: string;
  group: string;
  availability: "read_only" | "unavailable";
};
/** Who administers what here. The server asks again for every call; this only decides what is shown. */
export type Admin = {
  task: "hub" | "https" | "users" | "groups" | "password" | "mfa" | "sessions" | "timezone" | "network" | "application-access" | "desktop-networks" | "retention" | "backup" | "audit" | "capacity" | "operating" | "health";
  authority: "server" | "team" | "none";
  role: string;
  team?: string;
  timezone?: string;
  offers: ("network" | "retention" | "backup" | "capacity" | "operating" | "health" | "support" | "alerts" | "desktops")[];
};
export type Model = {
  version: 1;
  title: string;
  subtitle?: string;
  principal?: { displayName: string; detail?: string; timezone?: string };
  nav: (ProductNavigationItem & { current?: boolean })[];
  notice?: { tone: Tone; title: string; text: string };
  logout?: Post;
} & (
  | { page: "login"; login?: Post; address?: string }
  | { page: "password" }
  | { page: "factor" }
  | { page: "admin"; admin: Admin }
  | { page: "public"; html: string }
  | { page: "docs"; html: string }
  | { page: "administration"; tasks: Task[] }
  | ({
      cards: { id?: string; title: string; sections: Block[] }[];
      empty: string;
    } & (
      | {
          page: "overview";
          readiness: Block[];
          stats?: { label: string; value: string; detail?: string }[];
          attention?: { title: string; text: string; path: string };
        }
      | { page: "clients"; address?: string }
      | { page: "applications" }
      | { page: "sessions" | "files" | "sign-ins" }
    ))
);

// Interpret only the keywords used by v1. No runtime code generation under CSP.
type Rule = {
  type?: string;
  $ref?: string;
  oneOf?: Rule[];
  const?: number;
  enum?: string[];
  pattern?: string;
  minimum?: number;
  maximum?: number;
  minItems?: number;
  maxItems?: number;
  minLength?: number;
  maxLength?: number;
  items?: Rule;
  required?: string[];
  properties?: Record<string, Rule | undefined>;
};
function matches(r: Rule, v: unknown): boolean {
  if (r.$ref)
    return matches(
      schema.definitions[r.$ref.slice("#/definitions/".length) as keyof typeof schema.definitions],
      v,
    );
  if (r.oneOf) return r.oneOf.filter((x) => matches(x, v)).length === 1;
  if (r.const !== undefined) return v === r.const;
  if (r.type === "array")
    return (
      Array.isArray(v) &&
      (r.minItems === undefined || v.length >= r.minItems) &&
      (r.maxItems === undefined || v.length <= r.maxItems) &&
      v.every((x) => matches(r.items!, x))
    );
  if (r.type === "object")
    return (
      !!v &&
      typeof v === "object" &&
      !Array.isArray(v) &&
      r.required!.every((k) => Object.hasOwn(v, k)) &&
      Object.entries(v).every(
        ([k, x]) =>
          Object.hasOwn(r.properties!, k) && matches(r.properties![k]!, x),
      )
    );
  if (r.type === "integer") return typeof v === "number" && Number.isSafeInteger(v) && v >= r.minimum! && v <= r.maximum!;
  if (r.type === "boolean") return typeof v === "boolean";
  return (
    r.type === "string" &&
    typeof v === "string" &&
    (r.minLength === undefined || Array.from(v).length >= r.minLength) &&
    (r.maxLength === undefined || Array.from(v).length <= r.maxLength) &&
    (!r.enum || r.enum.includes(v)) &&
    (!r.pattern || new RegExp(r.pattern).test(v))
  );
}
export function valid(v: unknown): v is Model {
  return matches(schema, v);
}
