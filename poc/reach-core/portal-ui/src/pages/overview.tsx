import { Card } from "@datarelay-labs/foundation";
import type { Model } from "../model";
import {
  Grid,
  ItemList,
  ListRow,
  PageSection,
  StatTile,
  StatusPill,
} from "../ui";

export function Overview({
  model: m,
}: {
  model: Extract<Model, { page: "overview" }>;
}) {
  const apps = m.readiness.filter(
    (row) =>
      row.kind !== "Desktop target" &&
      (row.kind || row.lines[0] === "login_required"),
  );
  const needed = apps.find((row) => row.lines[0] === "login_required");
  const desktops = m.readiness.filter(
    (row) => row.kind === "Desktop target",
  ).length;
  return (
    <>
      {m.attention && (
        <Card>
          <div className="reach-line">
            <h2>{m.attention.title}</h2>
            <a
              className="dr-button dr-button--md dr-button--primary"
              href={needed?.links?.[0]?.path ?? m.attention.path}
            >
              Review sign-in
            </a>
          </div>
        </Card>
      )}
      {m.stats && (
        <Grid columns={3}>
          {m.stats.map((stat) => (
            <StatTile key={stat.label} {...stat} />
          ))}
        </Grid>
      )}
      <PageSection
          title="Application readiness"
          description={
            m.stats &&
            [
              apps.length + " registered",
              desktops +
                (desktops === 1 ? " desktop target" : " desktop targets"),
              m.stats[1].value +
                (m.stats[1].value === "1" ? " active grant" : " active grants"),
            ].join(" · ")
          }
        >
          <Card>
          <div className="reach-stack">
          {!m.readiness.length && (
            <div>{m.stats ? "No registered applications." : m.empty}</div>
          )}
          <ItemList>
            {m.readiness.map((row, i) => {
              const link = row.links?.[0];
              const state = row.auth ?? row.lines[0];
              const signIn = state === "login_required";
              return (
                <ListRow
                  key={i}
                  title={
                    link && !signIn ? (
                      <a href={link.path}>{row.title}</a>
                    ) : (
                      row.title
                    )
                  }
                  meta={
                    row.kind ?? (signIn ? undefined : row.lines.join(" · "))
                  }
                  status={(row.kind || signIn) && <StatusPill state={state} />}
                  action={link && signIn && <a className="dr-button dr-button--secondary" href={link.path}>Sign in</a>}
                />
              );
            })}
          </ItemList>
          <div className="reach-meta">
            Your AI client starts Work. Reach does not open Work for you.
          </div>
          </div>
          </Card>
      </PageSection>
    </>
  );
}
