import { createRoot } from "react-dom/client";
import { useLayoutEffect } from "react";
import {
  Alert,
  AuthLayout,
  Card,
  EmptyState,
  ProductShell,
  ThemeRoot,
} from "@datarelay-labs/foundation";
import "@datarelay-labs/foundation/styles.css";
import "./portal.css";
import { valid, type Model } from "./model";
import { Administration } from "./pages/administration";

import { Continuations, Form, type Continuation } from "./ui/forms";
import { ContentWidth } from "./ui";
import { Applications } from "./pages/applications";
import { Overview } from "./pages/overview";

import { Activity } from "./pages/activity";
import { Team } from "./pages/team";
import { CopyField } from "./ui/copy";
import { ReachMark } from "./brand";

const descriptions = {
  overview: "What needs you today and how your applications are doing.",
  applications: "Register applications, sign in, and see their Work.",
  clients: "Connect ChatGPT or Claude to your Reach address.",
  sessions: "Work your AI clients have open.",
  files: "Files captured during your Work.",
  administration: "What this Reach deployment provides to you.",
  target: "Sign in to a target and return control in the trusted viewer.",
  team: "Who is in your team, what it may use, and what was changed.",
  "sign-ins": "Browsers signed in to Reach as you, and what ends what.",
};

function TrustedHtml({
  model,
}: {
  model: Extract<Model, { page: "public" | "docs" }>;
}) {
  return <div dangerouslySetInnerHTML={{ __html: model.html }} />;
}
function Portal({ m, pending, viewers }: { m: Model; viewers: Map<string,string>; pending: HTMLElement | null }) {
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
        brandMark={<ReachMark size="login" />}
        title={m.title}
        subtitle={m.subtitle}
        description={m.secret ? "This code is for one person only." : m.login?.action.endsWith("/join")
          ? "Use the code your team administrator sent you. Never enter your DP password here."
          : "Use your own invitation code. Never enter your DP password here."}
      >
        {notice}
        {m.secret && <CopyField value={m.secret} />}
        {m.login ? (
          <Form form={m.login} />
        ) : m.back ? (
          <a href={m.back.path}>{m.back.label}</a>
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
          <ContentWidth prose>{m.html ? <TrustedHtml model={m} /> : <EmptyState title={m.title} />}</ContentWidth>
        </Card>
      </div>
    );
  return (
    <ProductShell
      product={{
        name: "Reach",
        shortName: "Reach",
        subtitle: "Member portal",
        mark: <ReachMark />,
        homePath: "/native-login/member/portal/overview",
      }}
      navigation={m.nav}
      isNavigationItemActive={(item, path) => item.path === path}
      currentPath={m.nav.find((n) => n.current)?.path ?? location.pathname}
      onNavigate={(path) => location.assign(path)}
      pageTitle={m.title}
      pageSubtitle={descriptions[m.page]}
      principal={m.principal}
      userActions={m.logout && (m.logout.note
        ? <details><summary>Sign out</summary><Form form={m.logout} variant="danger" /></details>
        : <Form form={m.logout} variant="secondary" />)}
    >
      <ContentWidth>
        {notice}
        {m.page === "administration" ? (
          <Administration tasks={m.tasks} />
        ) : m.page === "applications" ? (
          <Applications viewers={viewers} cards={m.cards} pending={pending} empty={m.empty} />
        ) : m.page === "overview" ? (
          <Overview model={m} />
        ) : m.page === "team" ? (
          <Team cards={m.cards} />
        ) : (
          <Activity model={m} pending={pending} />
        )}
      </ContentWidth>
    </ProductShell>
  );
}
function mount() {
  const root = document.getElementById("reach-root");
  const data = document.querySelector(
    'script#reach-model[type="application/json"]',
  );
  if (!root || !data) return;
  // When the island will not mount, the server-rendered fallback is the page:
  // show it at once instead of after the short delay portal.css allows a mount.
  const keepFallback = () => root.setAttribute("data-fallback", "shown");
  let model: unknown;
  try {
    model = JSON.parse(data.textContent ?? "");
    if (!valid(model)) return keepFallback();
  } catch {
    return keepFallback();
  }
  // Keep opaque continuation values and trusted viewer URLs out of JSON.
  // Move the original region so pending.js retains its live DOM reference.
  const pending = root.querySelector<HTMLElement>("#pending-logins");
  const viewers = new Map<string,string>();
  for (const link of root.querySelectorAll<HTMLAnchorElement>("a[data-viewer]")) {
    if (link.dataset.viewer && link.origin === location.origin && link.pathname.startsWith("/native-login/"))
      viewers.set(link.dataset.viewer, link.href);
  }
  const continuations: Continuation[] = [];
  for (const { form, name, value } of root.querySelectorAll<HTMLInputElement>(
    'input[name="resume"][type="hidden"], input[name="next"][type="hidden"]',
  )) {
    const action = form?.getAttribute("action");
    if (action === "/native-login/member/session" || action === "/native-login/member/target")
      continuations.push({ action, name, value });
  }
  createRoot(root).render(
    <ThemeRoot
      theme={
        matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"
      }
    >
      <Continuations.Provider value={continuations}>
        <Portal viewers={viewers} m={model} pending={pending} />
      </Continuations.Provider>
    </ThemeRoot>,
  );
}
mount();
