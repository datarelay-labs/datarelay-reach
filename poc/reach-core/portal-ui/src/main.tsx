import { createRoot } from "react-dom/client";
import { useLayoutEffect } from "react";
import {
  Alert,
  Card,
  EmptyState,
  ProductShell,
  ThemeRoot,
} from "@datarelay-labs/foundation";
import "@datarelay-labs/foundation/styles.css";
import "./portal.css";
import { valid, type Admin, type Model } from "./model";
import { Status } from "./pages/administration";
import { Administration } from "./admin";
import { setZone } from "./admin/time";
import { draftsOf } from "./pages/drafts";

import { Continuations, Form, type Continuation } from "./ui/forms";
import { ContentWidth } from "./ui";
import { Applications } from "./pages/applications";
import { Overview } from "./pages/overview";

import { Activity } from "./pages/activity";
import { ChoosePassword, SecondFactor, SignIn } from "./ui/entry";
import { ReachMark } from "./brand";

const descriptions = {
  overview: "What needs you today and how your applications are doing.",
  applications: "Register applications, sign in, and see their Work.",
  clients: "Connect ChatGPT or Claude to your Reach address.",
  sessions: "Work your AI clients have open.",
  files: "Files captured during your Work.",
  administration: "Which parts of Reach work for you right now.",
  target: "Sign in to a target and return control in the trusted viewer.",
  "sign-ins": "Browsers signed in to Reach as you, and what ends what.",
};

const purposes: Record<Admin["task"], string> = {
  hub: "Accounts, address, recovery and records of this Reach.",
  https: "Which certificate Reach uses, and what plain HTTP does.",
  users: "Who may use Reach, in which group and role, and what each user may use.",
  groups: "The users of a group, what they may use, and what each has registered and open.",
  password: "Your own password.",
  mfa: "A code from your phone besides the password.",
  sessions: "Browsers that are signed in to Reach.",
  timezone: "In which timezone times are shown.",
  network: "Where people and AI clients reach this Reach.",
  "application-access": "Which web applications and DPs Reach may open.",
  "desktop-networks": "Where the desktops are that Reach may connect to.",
  retention: "How long records are kept.",
  backup: "Copies of this Reach to go back to.",
  audit: "Who did what, and what was refused.",
  health: "Whether this server and its parts work.",
  capacity: "Workers, waiting people and limits.",
  operating: "Remote Desktop, sign-ins, Work and browsers.",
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
    return <SignIn m={m} />;
  if (m.page === "factor") return <SecondFactor m={m} />;
  if (m.page === "password") return <ChoosePassword m={m} />;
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
        subtitle: "Access for AI clients",
        mark: <ReachMark />,
        homePath: "/native-login/member/portal/overview",
      }}
      navigation={m.nav}
      isNavigationItemActive={(item, path) => item.path === path}
      currentPath={m.nav.find((n) => n.current)?.path ?? location.pathname}
      onNavigate={(path) => location.assign(path)}
      pageTitle={m.title}
      pageSubtitle={m.page === "admin" ? purposes[m.admin.task] : descriptions[m.page]}
      principal={m.principal}
      userActions={m.logout && (m.logout.note
        ? <details><summary>Sign out</summary><Form form={m.logout} variant="danger" /></details>
        : <Form form={m.logout} variant="secondary" />)}
    >
      <ContentWidth>
        {notice}
        {m.page === "administration" ? (
          <Status tasks={m.tasks} />
        ) : m.page === "admin" ? (
          <Administration admin={m.admin} />
        ) : m.page === "applications" ? (
          <Applications viewers={viewers} cards={m.cards} pending={pending} empty={m.empty} />
        ) : m.page === "overview" ? (
          <Overview model={m} />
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
  setZone(model.principal?.timezone);
  draftsOf(model.principal && model.page !== "login" ? document.querySelector<HTMLMetaElement>('meta[name="reach-drafts"]')?.content : undefined);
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
    'input[name="resume"][type="hidden"], input[name="next"][type="hidden"], input[name="attempt"][type="hidden"], input[name="member"][type="hidden"]',
  )) {
    const action = form?.getAttribute("action");
    if (action === "/native-login/member/session" || action === "/native-login/member/session/code" || action === "/native-login/member/password" || action === "/native-login/member/target")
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
