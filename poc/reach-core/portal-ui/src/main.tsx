import { createRoot } from "react-dom/client";
import { createContext, useContext, useLayoutEffect, useRef, useState } from "react";
import {
  Alert,
  AuthLayout,
  Button,
  Card,
  EmptyState,
  ProductShell,
  StatusBadge,
  TextField,
  ThemeRoot,
} from "@datarelay-labs/foundation";
import "@datarelay-labs/foundation/styles.css";
import "./portal.css";
import { valid, type Model, type Block, type Post } from "./model";
import { Administration } from "./pages/administration";

const Continuations = createContext(new Map<string, string>());

function Form({ form: f }: { form: Post }) {
  const resume = useContext(Continuations).get(f.action);
  return (
    <form
      className="reach-stack"
      aria-label={f.submit.label}
      method={f.method}
      action={f.action}
    >
      {resume && !f.fields.some((x) => x.name === "resume") && (
        <input type="hidden" name="resume" value={resume} />
      )}
      {f.fields.map((x) => (
        <input key={x.name} type="hidden" {...x} />
      ))}
      {f.inputs?.map(({ label, name, required, value }) =>
        ["origins", "dp"].includes(name) ? (
          <label key={name}>
            {label}
            <textarea name={name} defaultValue={value} required={required} />
          </label>
        ) : (
          <TextField
            key={name}
            name={name}
            label={label}
            type={
              name === "code"
                ? "password"
                : name === "genericOrigin"
                  ? "url"
                  : "text"
            }
            autoComplete={
              name === "member"
                ? "username"
                : name === "code"
                  ? "off"
                  : undefined
            }
            maxLength={name === "alias" ? 300 : undefined}
            required={required}
            defaultValue={value}
          />
        ),
      )}
      {f.confirm && (
        <label className="reach-confirm">
          <input required type="checkbox" name={f.confirm.name} value="yes" />
          {f.confirm.label}
        </label>
      )}
      <Button type="submit" variant={f.dangerous ? "danger" : f.submit.variant}>
        {f.submit.label}
      </Button>
    </form>
  );
}
function Section({ data: b }: { data: Block }) {
  return (
    <section className="reach-stack">
      <h3>{b.title}</h3>
      {b.badge && (
        <span data-auth={b.auth}>
          <StatusBadge tone={b.badge.tone}>{b.badge.label}</StatusBadge>
        </span>
      )}
      {b.lines.map((line, i) => (
        <div key={i}>{line}</div>
      ))}
      {b.links?.map((link, i) => (
        <a key={i} href={link.path}>
          {link.label}
        </a>
      ))}
      <div className="reach-actions">
        {b.forms?.map((f, i) => (
          <Form key={i} form={f} />
        ))}
      </div>
    </section>
  );
}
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
      <h2>Common MCP endpoint</h2>
      <div className="reach-stack">
        <code ref={code} id="mcp-address">
          {address}
        </code>
        <Button id="copy-mcp" onClick={copy}>
          Copy MCP address
        </Button>
        <span id="copy-status" role="status">
          {feedback}
        </span>
        <div>
          ChatGPT · Create an MCP app. Claude · Add a custom connector. Use
          OAuth and approve your own connection.
        </div>
        <div>
          Client names are self-registered and unverified. Labels reflect
          registered callback hosts. Revoking a grant stops only that
          connection. Reach and target sign-ins stay separate.
        </div>
      </div>
    </Card>
  );
}
function TrustedHtml({
  model,
}: {
  model: Extract<Model, { page: "public" | "docs" }>;
}) {
  return <div dangerouslySetInnerHTML={{ __html: model.html }} />;
}
function Portal({ m, pending }: { m: Model; pending: HTMLElement | null }) {
  useLayoutEffect(() => {
    const fallback = document.querySelector<HTMLLinkElement>(
      'link[href="/native-login/member/reach.css"]',
    );
    if (fallback) fallback.disabled = true;
  }, []);
  const notice = m.notice && (
    <Alert tone={m.notice.tone} title={m.notice.title}>
      {m.notice.text}
    </Alert>
  );
  if (m.page === "login")
    return (
      <AuthLayout
        productName="Reach"
        productSubtitle="Member portal"
        title={m.title}
        subtitle={m.subtitle}
        description="Use your own invitation code. Never enter your DP password here."
      >
        {notice}
        {m.login ? (
          <Form form={m.login} />
        ) : (
          <a href="/native-login/member/">Return to sign-in</a>
        )}
      </AuthLayout>
    );
  if (m.page === "public" || m.page === "docs")
    return (
      <div className="reach-public">
        <Card>
          {!m.html && <h1>{m.title}</h1>}
          {notice}
          {m.html ? <TrustedHtml model={m} /> : <EmptyState title={m.title} />}
        </Card>
      </div>
    );
  return (
    <ProductShell
      product={{
        name: "Reach",
        shortName: "Reach",
        subtitle: "Member portal",
        homePath: "/native-login/member/portal/overview",
      }}
      navigation={m.nav}
      isNavigationItemActive={(item, path) => item.path === path}
      currentPath={m.nav.find((n) => n.current)?.path ?? location.pathname}
      onNavigate={(path) => location.assign(path)}
      pageTitle={m.title}
      pageSubtitle={m.page === "target" ? undefined : m.subtitle}
      principal={m.principal}
      userActions={m.logout && <Form form={m.logout} />}
    >
      <div className="reach-stack">
        {notice}
        {m.page === "administration" ? (
          <Administration tasks={m.tasks} />
        ) : (
          <>
            {m.page === "target" && m.subtitle && (
              <Alert tone="info">{m.subtitle}</Alert>
            )}
            {m.page === "overview" && m.attention && (
              <Alert tone="warning" title={m.attention.title}>
                {m.attention.text} <a href={m.attention.path}>Applications</a>
              </Alert>
            )}
            {m.page === "overview" && m.stats && (
              <div className="reach-summary reach-stats">
                {m.stats.map(({ label, value, detail }) => (
                  <Card key={label} title={label}>
                    <strong>{value}</strong>
                    {detail && <div>{detail}</div>}
                  </Card>
                ))}
              </div>
            )}
            {m.page === "clients" && m.address && (
              <Address address={m.address} />
            )}
            {m.page === "files" && (
              <Alert tone="info">
                Coverage and freshness are unverified. Keeping a capture does
                not prevent expiry or sign-out cleanup.
              </Alert>
            )}
            {m.page === "sessions" && (
              <Alert tone="info">
                Ending Work closes only its browsers. The application remains
                registered.
              </Alert>
            )}
            <div
              className={
                m.page === "overview" ? "reach-summary" : "reach-stack"
              }
            >
              {m.cards.map((c, i) => (
                <article id={pending && c.id === pending.id ? undefined : c.id} key={i}>
                  <Card>
                    <h2>{c.title}</h2>
                    {pending && c.id === pending.id && (
                      <div ref={(node) => { if (node) node.append(pending); }} />
                    )}
                    {c.sections.map((s, j) => (
                      <Section key={j} data={s} />
                    ))}
                  </Card>
                </article>
              ))}
            </div>
            {!m.cards.length && <EmptyState title={m.empty} />}
            {m.page === "overview" && m.readiness.length > 0 && (
              <Card>
                <h2>Readiness</h2>
                <ul className="reach-stack">
                  {m.readiness.map((b, i) => (
                    <li key={i}>
                      <Section data={{
                        ...b,
                        lines: b.lines.map((line) =>
                          line === "login_required" ? "Sign-in required" :
                          line === "ready" ? "Ready" : line,
                        ),
                      }} />
                    </li>
                  ))}
                </ul>
              </Card>
            )}
          </>
        )}
      </div>
    </ProductShell>
  );
}
function mount() {
  const root = document.getElementById("reach-root");
  const data = document.querySelector(
    'script#reach-model[type="application/json"]',
  );
  if (!root || !data) return;
  let model: unknown;
  try {
    model = JSON.parse(data.textContent ?? "");
    if (!valid(model)) return;
  } catch {
    return;
  }
  // Keep opaque continuation values and trusted viewer URLs out of JSON.
  // Move the original region so pending.js retains its live DOM reference.
  const pending = root.querySelector<HTMLElement>("#pending-logins");
  const continuations = new Map<string, string>();
  for (const input of root.querySelectorAll<HTMLInputElement>(
    'input[name="resume"][type="hidden"]',
  )) {
    const action = input.form?.getAttribute("action");
    if (action === "/native-login/member/session" || action === "/native-login/member/target")
      continuations.set(action, input.value);
  }
  createRoot(root).render(
    <ThemeRoot
      theme={
        matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"
      }
    >
      <Continuations.Provider value={continuations}>
        <Portal m={model} pending={pending} />
      </Continuations.Provider>
    </ThemeRoot>,
  );
}
mount();
