import { AdminTaskCatalog, EmptyState } from "@datarelay-labs/foundation";
import type { Task } from "../model";
export function Administration({ tasks }: { tasks: Task[] }) {
  if (!tasks.length) return <EmptyState title="Administration unavailable" />;
  return [
    "Access & Security",
    "Platform & Network",
    "Lifecycle & Recovery",
    "Operations & Audit",
  ].map((group) => (
    <section key={group}>
      <h2>{group}</h2>
      <AdminTaskCatalog
        showUnavailable
        tasks={tasks.filter((t) => t.group === group)}
      />
    </section>
  ));
}
