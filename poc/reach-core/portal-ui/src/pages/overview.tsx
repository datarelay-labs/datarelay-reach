import { needsSignIn } from "../ui/status";
import { Card } from "@datarelay-labs/foundation";
import type { Block, Model } from "../model";
import { DESKTOP_KIND } from "./desktops";
import { Grid, PageSection, StatePill, StatTile, StatusPill } from "../ui";

const kindOf = (row: Block) => row.kind === "Desktop target" ? DESKTOP_KIND : row.kind === "DP" ? "Stellar Cyber DP" : row.kind;

export function Overview({
  model: m,
}: {
  model: Extract<Model, { page: "overview" }>;
}) {
  const needed = m.readiness.flatMap(({ auth, links, title, account, connection }) => {
    const path = links?.[0]?.path;
    return path && auth && needsSignIn(auth)
      ? [{ path, title, account, reason: connection?.reason ?? "" }]
      : [];
  });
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
      <PageSection title="Application readiness">
        <Card>
          {m.readiness.length ? (
            <table className="reach-table">
              <thead><tr><th scope="col">Application type</th><th scope="col">Name</th><th scope="col">Status</th></tr></thead>
              <tbody>
                {m.readiness.map((row, i) => {
                  const link = row.links?.[0];
                  return (
                    <tr key={i}>
                      <td>{kindOf(row)}</td>
                      <th scope="row">{link ? <a href={link.path}>{row.title}</a> : row.title}</th>
                      <td>{row.connection
                        ? <StatePill status={row.connection.status} label={row.connection.label} />
                        : row.auth && <StatusPill state={row.auth} />}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          ) : <div>{m.stats ? "No registered applications." : m.empty}</div>}
        </Card>
      </PageSection>
    </>
  );
}
