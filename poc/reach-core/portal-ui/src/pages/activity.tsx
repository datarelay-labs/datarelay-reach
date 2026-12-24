import { WorkFacts } from "../ui/workFacts";
import { workIdentity, type Identity } from "../ui/work";
import { DesktopFacts } from "../ui/desktop";
import { useRef, useState } from "react";
import { Button, Card } from "@datarelay-labs/foundation";
import type { Block, Model } from "../model";
import { ActionMenu, Grid, ItemList, KeyValueList, ListRow, PageSection, StatusPill } from "../ui";
import { Form } from "../ui/forms";

function Address({ address }: { address: string }) {
  const code = useRef<HTMLElement>(null);
  const [feedback, set] = useState("");
  async function copy() {
    try {
      await navigator.clipboard.writeText(address);
      set("Copied");
    } catch {
      const range = document.createRange();
      range.selectNodeContents(code.current!);
      const s = getSelection();
      s?.removeAllRanges();
      s?.addRange(range);
      set("Press Ctrl+C");
    }
  }
  return (
    <Card>
      <div className="reach-stack">
        <h2>Your Reach address</h2>
        <div className="reach-line">
          <code className="reach-field reach-grow" ref={code} id="mcp-address">{address}</code>
          <Button id="copy-mcp" onClick={copy}>Copy</Button>
        </div>
        <span id="copy-status" role="status">{feedback}</span>
      </div>
    </Card>
  );
}

function Guide() {
  return (
    <div id="connect">
      <PageSection title="Connect a client">
        <Card>
          <Grid columns={2}>
            {["ChatGPT", "Claude"].map(client => (
              <section key={client}>
                <h3>{client}</h3>
                <ol>
                  <li>{client === "ChatGPT" ? "Create an MCP app." : "Add a custom connector."}</li>
                  <li>Use your Reach address above.</li>
                  <li>Use OAuth and approve your own connection.</li>
                </ol>
              </section>
            ))}
          </Grid>
        </Card>
      </PageSection>
    </div>
  );
}

function TrustedLogin({pending}: {pending: HTMLElement | null}) {
  return (
    <>
      <Card>
        <ol className="reach-grid reach-steps" data-columns="3">
          <li>Sign in using the trusted viewer.</li>
          <li>Check the target and account.</li>
          <li>Return control in the viewer only when you own input.</li>
        </ol>
        <p className="reach-meta">Signing in alone does not hand back control.</p>
      </Card>
      {pending && (
        <PageSection title="Pending trusted logins">
          <Card>
            <div ref={node => { if (node) node.append(pending); }} />
          </Card>
        </PageSection>
      )}
    </>
  );
}

function Facts({block: b, title}: {block: Block; title: string}) {
  const { grant, evidence } = b;
  if (grant) return <KeyValueList rows={[
    ["Access", `Grant active until ${grant.expires}`], ["Live status", "Reach cannot see whether the client is connected right now."],
    ["Client ID digest", grant.client], ["Scope", grant.scope], ["Expires", grant.expires],
    ...(grant.created ? [["Connected", grant.created] as [string, string]] : []),
    ...(grant.last_used ? [["Last used", grant.last_used] as [string, string]] : []),
    ["Grant", grant.id], ["Callback host", grant.callback],
  ]} />;
  if (evidence) return (
    <>
      <div>{evidence.work} · {evidence.source}</div>
      <div>{evidence.kind} · {evidence.bytes} bytes · Expires {evidence.expires}</div>
      <details>
        <summary>SHA-256 <code title={evidence.sha}>{evidence.sha.slice(0,12)}</code></summary>
        <code className="reach-digest">{evidence.sha}</code>
        <div>{title}</div>
      </details>
    </>
  );
  return (
    <>
      {!["Work", "Authentication", "Sign-in"].includes(b.title) && <div>{b.title}</div>}
      {b.lines.map((line,i) => <div key={i}>{line}</div>)}
      {b.links?.map(link => <a key={link.path} href={link.path}>{link.label}</a>)}
    </>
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
    const danger = form.confirm || form.dangerous || form.submit.variant === "danger";
    const list = danger || op === "retain" ? more : visible;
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
  files: "Available files", target: "Registered applications", "sign-ins": "Your sign-ins",
};
type ActivityModel = Extract<Model, { cards: unknown }> & {page: keyof typeof headings};

export function Activity({model: m, pending}: {model: ActivityModel; pending: HTMLElement | null}) {
  const cards = m.cards.filter(c => c.id !== "pending-logins");
  const workCards = m.page === "sessions" || m.page === "target" ? cards : [];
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
  const address = m.page === "clients" && m.address;
  if (!cards.length && m.notice?.tone === "critical" && !pending) return null;
  return (
    <>
      {address && <><Address address={address} /><Guide /></>}
      {m.page === "target" && <TrustedLogin pending={pending} />}
      <PageSection title={headings[m.page]}>
        <Card>
          {cards.length ? (
            <ItemList>
              {cards.flatMap((card,i) => card.sections.map((block,j) =>
                <ActivityRow page={m.page} key={i+"-"+j} title={card.title} block={block}
                  identity={identities.get(block.work?.id ?? block.sessions?.[0]?.work_id ?? "")}
                  desktops={block.work ? controlled.get(block.work.id) ?? [] : []} />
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
          Client names are self-registered and unverified. Labels reflect registered callback hosts.
          Revoking a grant stops only that connection. Reach and target sign-ins stay separate.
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
          Coverage and freshness are unverified. Keeping a capture does not prevent expiry or sign-out cleanup.
        </div>}
      </PageSection>
    </>
  );
}
