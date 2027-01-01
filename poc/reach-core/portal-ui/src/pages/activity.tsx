import { WorkFacts } from "../ui/workFacts";
import { workIdentity, type Identity } from "../ui/work";
import { DesktopFacts } from "../ui/desktop";
import { useState } from "react";
import { Button, Card } from "@datarelay-labs/foundation";
import type { Block, Model, Post } from "../model";
import { ActionMenu, Grid, ItemList, KeyValueList, ListRow, PageSection, StatusPill } from "../ui";
import { CopyField } from "../ui/copy";
import { clock, size, timed } from "../admin/time";
import { Form } from "../ui/forms";

function Address({ address }: { address: string }) {
  return (
    <Card>
      <div className="reach-stack">
        <h2>Your Reach address</h2>
        <CopyField value={address} id="mcp-address" button="copy-mcp" />
      </div>
    </Card>
  );
}

function Guide() {
  return (
    <div id="connect">
      <PageSection title="Connect a client">
        <Card>
          <p>Add Reach to your AI client once. You need the address above and your Reach account.</p>
          <Grid columns={2}>
            {["ChatGPT", "Claude"].map(client => (
              <section key={client} className="reach-stack">
                <h3>{client}</h3>
                <ol>
                  <li>{client === "ChatGPT" ? "Create an app with a custom MCP server." : "Add a custom connector."}</li>
                  <li>Paste your Reach address and choose OAuth.</li>
                  <li>Sign in to Reach and approve.</li>
                </ol>
                <div><a className="dr-button dr-button--secondary" href={"/reach/connect/" + client.toLowerCase()} target="_blank" rel="noopener">Setup guide with pictures</a></div>
              </section>
            ))}
          </Grid>
        </Card>
      </PageSection>
    </div>
  );
}

function Facts({block: b, title}: {block: Block; title: string}) {
  const { grant, evidence } = b;
  const time = clock();
  if (grant) return <>
    <div>{grant.kind && grant.kind !== title && `${grant.kind} · `}{grant.last_used ? "Last used " + time(grant.last_used) : "Not used yet"}</div>
    <details>
      <summary>Details</summary>
      <KeyValueList rows={[
        ["Connected", grant.created ? time(grant.created) : "Unknown"],
        ["Access until", time(grant.expires)],
        ["Callback host", grant.callback],
        ["Grant", grant.id], ["Client ID digest", grant.client], ["Scope", grant.scope]]} />
      <div>Reach cannot see whether the client is connected right now.</div>
    </details>
  </>;
  if (evidence) return (
    <>
      <div>{[evidence.source, evidence.client, evidence.label].filter(Boolean).join(" · ")}</div>
      {evidence.page && <div>{evidence.page}</div>}
      <div>{evidence.kind} · {size(Number(evidence.bytes))} · {time(evidence.at)} · Expires {time(evidence.expires)}</div>
      <div>{evidence.retention === "Kept" ? "Available after Work ends." : "Removed when Work ends or the server restarts."}</div>
      <details>
        <summary>SHA-256 <code title={evidence.sha}>{evidence.sha.slice(0,12)}</code></summary>
        <code className="reach-digest">{evidence.sha}</code>
        <div>{title} · {evidence.bytes} bytes · {evidence.work}</div>
      </details>
    </>
  );
  return (
    <>
      {!["Work", "Authentication", "Sign-in"].includes(b.title) && <div>{b.title}</div>}
      {b.lines.map((line,i) => <div key={i}>{timed(line)}</div>)}
      {b.links?.map(link => <a key={link.path} href={link.path}>{link.label}</a>)}
    </>
  );
}

/** The name of a connection is changed where it stands. */
function Rename({ form }: { form: Post }) {
  const [editing, set] = useState(false);
  if (!editing) return <Button type="button" variant="secondary" onClick={() => set(true)}>Rename</Button>;
  return (
    <div className="reach-stack">
      <Form form={form} variant="primary" />
      <div className="reach-meta">Up to 40 characters. Only you see it. The connection and its rights stay as they are.</div>
      <Button type="button" variant="secondary" onClick={() => set(false)}>Cancel</Button>
    </div>
  );
}

function ActivityRow({page, title, block, identity, desktops}: {
  page: ActivityModel["page"];
  title: string;
  block: Block;
  identity?: Identity;
  desktops: string[];
}) {
  const name = block.evidence?.filename ?? title;
  const visible: React.ReactNode[] = [], more: React.ReactNode[] = [];
  for (const form of block.forms ?? []) {
    const op = form.fields.find(field => field.name === "action")?.value;
    if (op === "name") {
      visible.push(<Rename key="name" form={form} />);
      continue;
    }
    const danger = form.confirm || form.dangerous || form.submit.variant === "danger";
    const list = danger ? more : visible;
    list.push(<Form key={form.submit.label} form={form} newTab={op === "login"} variant={danger ? "danger" : "secondary"} />);
  }
  const human = page === "sessions" &&
    (desktops.length > 0 || block.browsers?.some(b => b.control.startsWith("Human")));
  const state = human ? "human" : block.evidence?.retention ?? block.auth ??
    (block.grant ? "Connected" : block.forms?.some(f => f.fields.some(x => x.name === "action" && x.value === "end")) ? "Open" : undefined);
  let meta = <Facts block={block} title={title} />;
  if (identity && block.work) {
    meta = <WorkFacts block={block} identity={identity} desktops={desktops} />;
  } else if (identity && block.sessions) {
    meta = <>
      <DesktopFacts sessions={block.sessions} section="target" identity={identity} />
      {block.lines.slice(1).map(line => <div key={line}>{line}</div>)}
    </>;
  }
  return (
    <ListRow title={name} meta={meta}
      status={<StatusPill state={state} />}
      action={<>{visible}{more.length > 0 && <ActionMenu label={name}>{more}</ActionMenu>}</>}
    />
  );
}

const headings = {
  clients: "Your connections", sessions: "Active Work",
  files: "Available files", "sign-ins": "Your sign-ins",
};
type ActivityModel = Extract<Model, { cards: unknown }> & {page: keyof typeof headings};

export function Activity({model: m}: {model: ActivityModel}) {
  // The name of the engine that shows a desktop says nothing to the person.
  const cards = m.cards.filter(c => c.id !== "pending-logins")
    .map(c => ({...c, title: c.title.replace(/^IronRDP · /, "Remote Desktop · ")}));
  const workCards = m.page === "sessions" ? cards : [];
  const blocks = workCards.flatMap(card => card.sections);
  const identities = workIdentity([
    ...blocks.flatMap(b => b.sessions ?? []),
    ...blocks.flatMap(b => b.work ?? []),
  ]);
  const controlled = new Map<string, string[]>();
  for (const card of workCards) for (const block of card.sections) {
    for (const session of block.sessions ?? []) if (session.control === "human") {
      const targets = controlled.get(session.work_id) ?? [];
      targets.push(card.title);
      controlled.set(session.work_id, targets);
    }
  }
  // The same content may have been collected more than once, by several AI clients or Works. Each collection is told. Whether the disk holds
  // it once is not known here: what is kept shares one original, what is temporary may not.
  const groups = new Map<string, {rows: React.ReactNode[]; name: string; by: Set<string>}>();
  for (const [i,card] of cards.entries()) for (const [j,block] of card.sections.entries()) {
    const e = block.evidence;
    const key = e && /^[a-f0-9]{64}$/.test(e.sha) ? e.sha + "/" + e.bytes : i+"-"+j;
    const group = groups.get(key) ?? {rows: [], name: e?.filename ?? "", by: new Set<string>()};
    if (e?.client) group.by.add(e.client);
    group.rows.push(<ActivityRow page={m.page} key={i+"-"+j} title={card.title} block={block}
      identity={identities.get(block.work?.id ?? block.sessions?.[0]?.work_id ?? "")}
      desktops={block.work ? controlled.get(block.work.id) ?? [] : []} />);
    groups.set(key, group);
  }
  const quota = cards.flatMap(card => card.sections).find(block => block.evidence?.quota)?.evidence?.quota;
  const address = m.page === "clients" && m.address;
  if (!cards.length && m.notice?.tone === "critical") return null;
  return (
    <>
      {address && <><Address address={address} /><Guide /></>}
      <PageSection title={headings[m.page]}>
        <Card>
          {cards.length ? (
            <ItemList>
              {[...groups].map(([key,{rows,name,by}]) => rows.length === 1 ? rows[0] : (
                <details key={key} open>
                  <summary>{name} · Collected {rows.length} times{by.size > 0 && " by " + [...by].join(", ")} · Same content</summary>
                  <ItemList>{rows}</ItemList>
                </details>
              ))}
            </ItemList>
          ) : address ? (
            <div><strong>No connected clients yet</strong><p>Authorize again from your AI client. Follow the <a href="#connect">connection guide</a> above.</p></div>
          ) : m.page === "sessions" ? (
            <div><strong>No open Work</strong><p>Your AI client starts Work; Reach does not open it for you.</p>
              <a href="/native-login/member/portal/clients">AI clients</a></div>
          ) : m.page === "files" ? (
            <div><strong>No available evidence</strong><p>Captures and files from your Work appear here.</p></div>
          ) : m.empty}
        </Card>
        {m.page === "clients" && <div className="reach-meta">
          The name you choose is shown wherever this connection works: in Sessions, Applications, the viewer and Evidence.
          Revoking a grant stops only that connection. Your sign-ins stay.
        </div>}
        {m.page === "sessions" && cards.length > 0 && <div className="reach-meta">
          Ending Work closes its browsers and ends its desktop sessions later.
        </div>}
        {m.page === "sessions" && <div className="reach-meta">
          Sessions lists Work that is open now. Applications shows saved sign-ins separately from open browsers.
        </div>}
        {m.page === "sign-ins" && <div className="reach-meta">
          Connecting an AI client or opening Work uses the sign-in you have and does not add one.
        </div>}
        {m.page === "files" && <div className="reach-meta">
          {quota && <div>Your kept files · {quota[0]} of {quota[1]} files · {size(quota[2])} of {size(quota[3])}. Each original counts once.</div>}
          <div>Temporary files end with the browser or Work. Keep originals you need before closing.</div>
          <div>Kept files survive Work closing and browser sign-out. Download a copy before expiry or deletion.</div>
          <div>This list shows what was collected. It does not show whether a page or a case was collected completely.</div>
        </div>}
      </PageSection>
    </>
  );
}
