import { authReason, needsSignIn } from "../ui/status";
import { Card } from "@datarelay-labs/foundation";
import type { Model } from "../model";
import { DESKTOP_KIND } from "./desktops";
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
                aria-label={`${row.title}, ${row.reason}, view app`}>
                <span>
                  <strong>{row.title}</strong>
                  <span>{row.reason}</span>
                  {row.account && <small>Requested account {row.account} · not verified</small>}
                </span>
                <span>View app <span aria-hidden="true">→</span></span>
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
                (desktops === 1 ? " remote desktop" : " remote desktops"),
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
                  meta={row.kind === "Desktop target" ? DESKTOP_KIND : row.kind}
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
