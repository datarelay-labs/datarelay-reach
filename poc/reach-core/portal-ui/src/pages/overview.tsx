import { authReason, needsSignIn } from "../ui/status";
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
  const apps = m.readiness.filter((row) => row.kind !== "Desktop target");
  const needed = apps.flatMap(({ auth, links, title, account }) => {
    const path = links?.[0]?.path;
    return path && auth && needsSignIn(auth)
      ? [{ path, title, account, reason: authReason(auth) }]
      : [];
  });
  const desktops = m.readiness.filter(
    (row) => row.kind === "Desktop target",
  ).length;
  return (
    <>
      {needed.length > 0 && (
        <Card>
          <div className="reach-stack reach-attention">
            <h2>{m.attention?.title ?? "Sign-in needed"}</h2>
            {needed.map((row) => (
              <a key={row.path} href={row.path}
                className={needed.length === 1 ? "dr-button dr-button--md dr-button--primary" : "dr-button dr-button--md dr-button--secondary"}>
                <span>
                  <strong>{row.title}</strong>
                  {row.account && <> · DP · account {row.account} (requested)</>}
                  {" · "}{row.reason}
                </span>
              </a>
            ))}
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
              return (
                <ListRow
                  key={i}
                  title={link ? <a href={link.path}>{row.title}</a> : row.title}
                  meta={row.kind}
                  status={row.auth && <StatusPill state={row.auth} />}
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
