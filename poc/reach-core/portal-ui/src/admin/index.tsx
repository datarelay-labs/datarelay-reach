import {Operation} from "./operation";
import {Capacity} from "./capacity";
import type { ReactNode } from "react";
import {
  AdministrationHub, createStandardAdministrationTasks, type AdministrationCoreTask, type AdministrationExtensionGroup, type StandardAdministrationTaskBindings,
} from "@datarelay-labs/foundation";
import type { Admin } from "../model";
import { Audit, HealthPage, Password, Sessions } from "./accounts";
import { ApplicationAccess } from "./applicationAccess";
import { DesktopNetworks } from "./desktopNetworks";
import { Groups } from "./groups";
import { Timezone } from "./timezone";
import { Users } from "./users";
import { Https, Network, TrialNotice } from "./address";
import { Backup, Retention } from "./keeping";
import { Mfa } from "./mfa";
import { PasswordAgain } from "./parts";

const HOME = "/native-login/member/portal/administration";
const PORTAL = "/native-login/member/portal/";

/** Reach's own words where the shared description names something Reach does differently. */
const WORDS: Record<string, Partial<Pick<AdministrationCoreTask, "label" | "description">>> = {
  "core.https": { description: "Certificate in use, issue, import and renew, and what plain HTTP does." },
  "core.users": { description: "Accounts, roles, and what each user may use: Browser, Native API, RDP and its desktops." },
  "core.password": { description: "Change your own password." },
  "core.mfa": { description: "A code from an authenticator app when you sign in, and recovery codes." },
  "core.sessions": { description: "Browsers that are signed in to Reach, and signing them out." },
  "core.network": { description: "Service domain, HTTP and HTTPS ports, and a reverse proxy in front." },
  "core.retention": { description: "How long audit entries and backups are kept." },
  "core.backup-import": { label: "Backup & Restore", description: "Back up this Reach, download and bring in backup files, and restore." },
  "core.audit": { description: "Who changed what, and what was refused." },
};

/** The tasks this person can really use here. What this server or person does not have is not listed. */
export function tasksOf(admin: Admin): readonly AdministrationCoreTask[] {
  const server = admin.authority === "server", some = admin.authority !== "none";
  const offered = (area: Admin["offers"][number]) => server && admin.offers.includes(area);
  const open: [string, string, boolean][] = [
    ["core.https", "https", offered("network")],
    ["core.users", "users", some],
    ["core.password", "password", true],
    ["core.mfa", "mfa", true],
    ["core.sessions", "sessions", true],
    ["core.timezone", "timezone", true],
    ["core.network", "network", offered("network")],
    ["core.retention", "retention", offered("retention")],
    ["core.backup-import", "backup", offered("backup")],
    ["core.audit", "audit", some],
    ["core.health", "health", offered("health")],
  ];
  const looked = (id: string) => id === "core.audit" || id === "core.health";
  const bindings = Object.fromEntries(open.filter(([, , on]) => on).map(([id, page]) => [id, {
    availability: looked(id) ? "read_only" : "supported",
    access: looked(id) ? "view" : "manage",
    target: { kind: "path", path: `${HOME}/${page}` },
  }])) as StandardAdministrationTaskBindings;
  return createStandardAdministrationTasks(bindings).map((task) => ({ ...task, ...WORDS[task.id] }));
}

function more(admin: Admin): AdministrationExtensionGroup[] {
  const groups = {
    id: "reach.groups", label: "Groups", description: "The users of a group, what they may use, and what each has registered and open.",
    availability: "supported" as const, access: "manage" as const, target: { kind: "path" as const, path: HOME + "/groups" },
  };
  const capacity = {...groups, id:"reach.capacity", label:"Capacity", description:"Running workers, waiting people and limits.", target:{kind:"path" as const,path:HOME+"/capacity"}};
  const extra = admin.authority === "server" && admin.offers.includes("capacity") ? [capacity] : [];
  if (admin.authority === "server" && admin.offers.includes("operating")) extra.push({...capacity, id:"reach.operating", label:"Operation", description:"Remote Desktop, sign-ins, Work and browsers.", target:{kind:"path",path:HOME+"/operating"}});
  const applications = {
    id: "reach.application-access", label: "Application access", description: "The networks, names and certificates of the applications Reach may open. A change holds at once, without a restart.",
    availability: "supported" as const, access: "manage" as const, target: { kind: "path" as const, path: HOME + "/application-access" },
  };
  const networks = {
    id: "reach.desktop-networks", label: "Remote Desktop networks", description: "The addresses Reach may open desktops at. A change holds at once, without a restart.",
    availability: "supported" as const, access: "manage" as const, target: { kind: "path" as const, path: HOME + "/desktop-networks" },
  };
  const status = {
    id: "reach.status", label: "Workspace status", description: "Which parts of Reach work for you right now.",
    availability: "read_only" as const, access: "view" as const, target: { kind: "path" as const, path: PORTAL + "workspace-status" },
  };
  return [{
    id: "reach.own", title: "Reach", description: "What only this product has.",
    tasks: admin.authority === "none" ? [status] : admin.authority !== "server" ? [groups, status]
      : [...extra, groups, applications, ...(admin.offers.includes("desktops") ? [networks] : []), status],
  }];
}

const PAGES: Record<Exclude<Admin["task"], "hub">, (props: { admin: Admin }) => ReactNode> = {
  https: Https, network: Network, "application-access": ApplicationAccess, "desktop-networks": DesktopNetworks, users: Users, groups: Groups, password: Password, mfa: Mfa, sessions: Sessions, timezone: Timezone,
  retention: Retention, backup: Backup, audit: Audit, health: HealthPage, capacity: Capacity, operating: Operation,
};

export function Administration({ admin }: { admin: Admin }) {
  const Page = admin.task === "hub" ? null : PAGES[admin.task];
  const own = admin.task === "https" || admin.task === "network";
  return (
    <>
      <PasswordAgain />
      {Page && <nav aria-label="Administration"><a href={HOME}>← All administration tasks</a></nav>}
      {admin.authority === "server" && admin.offers.includes("network") && !own && <TrialNotice />}
      {Page ? <Page admin={admin} /> : (
        <AdministrationHub productId="reach" showHeader={false} tasks={tasksOf(admin)} extensionGroups={more(admin)}
          onOpen={(task) => { if (task.target?.kind === "path") location.assign(task.target.path); }} />
      )}
    </>
  );
}
