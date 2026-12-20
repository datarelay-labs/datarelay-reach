import type { DesktopSession } from "../model";
import { KeyValueList } from "./index";
import { desktopControl, desktopLogin, desktopSignIn } from "./status";

export function DesktopFacts({ sessions, section }: {
  sessions: DesktopSession[];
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
        <details>
          <summary>Details</summary>
          <KeyValueList rows={rows} />
        </details>
      </div>
    );
  });
}
