import { WorkIdentity } from "./workFacts";
import type { Identity } from "./work";
import type { DesktopSession } from "../model";
import { KeyValueList } from "./index";
import { desktopControl, desktopLogin, desktopSignIn } from "./status";

export function DesktopFacts({ sessions, section, identity }: {
  sessions: DesktopSession[];
  identity?: Identity;
  section: "authentication" | "work" | "target";
}) {
  return sessions.map((session) => {
    const { work_label, work_id, state, control, login } = session;
    const clauses: string[] = [];
    const rows: [string, string][] = [["Work ID", work_id]];
    if (section !== "work") {
      clauses.push(desktopSignIn(state));
      rows.push(["State", state]);
      const progress = desktopLogin(login);
      if (progress && login) {
        clauses.push(progress);
        rows.push(["Login", login]);
      }
    }
    if (section !== "authentication") {
      clauses.push(desktopControl(control));
      rows.push(["Control", control]);
    }
    return (
      <div key={work_id}>
        {work_label}: {clauses.join(" · ")}
        {identity ? <WorkIdentity identity={identity} id={work_id} label={work_label} rows={rows.slice(1)} /> : <details>
          <summary>Details</summary>
          <KeyValueList rows={rows} />
        </details>}
      </div>
    );
  });
}
