import type { ComponentProps } from "react";
import { AdministrationHub, EmptyState } from "@datarelay-labs/foundation";
import type { Task } from "../model";

type HubTask = ComponentProps<typeof AdministrationHub>["tasks"][number];
type GroupId = HubTask["groupId"];

// The Core owns the four groups and their order; the Hub only presents them. An unknown
// group is a contract break, so it fails closed instead of being shown under another one.
const GROUP_IDS: Record<string, GroupId> = {
  "Access & Security": "access-security",
  "Platform & Network": "platform-network",
  "Lifecycle & Recovery": "lifecycle-recovery",
  "Operations & Audit": "operations-audit",
};
const ADMINISTRATION_PATH = "/native-login/member/portal/administration";

function slug(label: string): string {
  return label.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
}

// A member can only read this view. Read-only stays "view" (no Open or Manage action is
// rendered because no onOpen is passed) and a capability the Core cannot offer stays
// unavailable, so nothing unsupported is presented as working.
export function toHubTasks(tasks: Task[]): HubTask[] {
  return tasks.map((task) => {
    const groupId = GROUP_IDS[task.group];
    if (!groupId) throw new Error("unknown administration group: " + task.group);
    const id = slug(task.label);
    return {
      id,
      groupId,
      label: task.label,
      description: task.description,
      availability: task.availability,
      access: "view",
      target: { kind: "path", path: ADMINISTRATION_PATH + "#" + id },
    };
  });
}

export function Administration({ tasks }: { tasks: Task[] }) {
  if (!tasks.length) return <EmptyState title="Administration unavailable" />;
  return (
    <AdministrationHub
      productId="reach"
      tasks={toHubTasks(tasks)}
      showUnavailable
      showHeader={false}
    />
  );
}
