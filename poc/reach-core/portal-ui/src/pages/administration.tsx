import { Grid, PageSection, StatusPill } from "../ui";
import {
  ADMINISTRATION_CORE_GROUPS,
  Card,
  effectiveAdministrationAvailability,
  validateAdministrationHub,
  type AdministrationCoreTask,
  EmptyState,
} from "@datarelay-labs/foundation";
import type { Task } from "../model";

type HubTask = AdministrationCoreTask;
type GroupId = HubTask["groupId"];

// Only the casing of the gateway labels differs from the rc.4 metadata.
const GROUP_IDS = new Map(
  ADMINISTRATION_CORE_GROUPS.map((group) => [
    group.title.toLowerCase(),
    group.id,
  ]),
);
const ADMINISTRATION_PATH = "/native-login/member/portal/administration";

function slug(label: string): string {
  return label
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");
}

// A member can only read this view. Read-only stays "view" (no Open or Manage action is
// rendered because no onOpen is passed) and a capability the Core cannot offer stays
// unavailable, so nothing unsupported is presented as working.
export function toHubTasks(tasks: Task[]): HubTask[] {
  return tasks.map((task) => {
    const groupId = GROUP_IDS.get(task.group.toLowerCase());
    if (!groupId)
      throw new Error("unknown administration group: " + task.group);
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
  const catalog = toHubTasks(tasks);
  validateAdministrationHub({ productId: "reach", tasks: catalog });
  return (
    <Grid columns={2}>
      {ADMINISTRATION_CORE_GROUPS.map(({ id, title }) => (
        <div key={id} data-group-id={id}>
          <PageSection title={title} description={descriptions[id]}>
            {catalog
              .filter((task) => task.groupId === id)
              .map((task) => (
                <Card key={task.id}>
                  <div className="reach-stack">
                    <div className="reach-line">
                      <h3>{task.label}</h3>
                      <StatusPill
                        label={effectiveAdministrationAvailability(
                          task,
                        ).replaceAll("_", " ")}
                      />
                    </div>
                    <div>{task.description}</div>
                  </div>
                </Card>
              ))}
          </PageSection>
        </div>
      ))}
    </Grid>
  );
}

const descriptions: Record<GroupId, string> = {
  "access-security": "Your sign-in and AI connections.",
  "platform-network": "Engines running on this deployment.",
  "lifecycle-recovery": "Operators manage backup and recovery.",
  "operations-audit":
    "Your Work capacity. Only operators can access audit records.",
};
