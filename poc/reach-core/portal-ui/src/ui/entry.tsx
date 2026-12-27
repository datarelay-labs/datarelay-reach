import { useContext, useState } from "react";
import { AuthLayout, DataRelayLoginPage, PasswordChangeForm, type AuthResourceLink } from "@datarelay-labs/foundation";
import type { Model } from "../model";
import { ReachMark } from "../brand";
import { Continuations, Form } from "./forms";

const SIGN_IN = "/native-login/member/session";
const CHOOSE = "/native-login/member/password";
const RESOURCES: readonly AuthResourceLink[] = [
  { title: "Documentation", description: "Set up applications and AI clients", href: "/reach/docs" },
  { title: "About Reach", description: "What Reach is for", href: "/reach" },
  { title: "DataRelay Website", description: "datarelay.run", href: "https://datarelay.run", external: true },
];
const PRODUCT = {
  productName: "DataRelay Reach",
  productSubtitle: "Secure access for AI clients",
  description: "Let ChatGPT and Claude work with the applications, desktops and APIs you sign in to yourself. You keep the sign-in and decide when to hand over control.",
  resources: RESOURCES,
};

/** Sends a form the way a page without script would, so the answer is a page and the cookie comes with it. */
function post(action: string, fields: [string, string][]) {
  const form = document.createElement("form");
  form.method = "post";
  form.action = action;
  form.hidden = true;
  for (const [name, value] of fields) {
    const field = document.createElement("input");
    field.type = "hidden";
    field.name = name;
    field.value = value;
    form.append(field);
  }
  document.body.append(form);
  form.submit();
}

/** Where the person was going, which stays out of the model. */
function useGoing(action: string): [string, string][] {
  return useContext(Continuations).filter((x) => x.action === action).map((x) => [x.name, x.value]);
}

export function SignIn({ m }: { m: Extract<Model, { page: "login" }> }) {
  const going = useGoing(SIGN_IN);
  const [busy, setBusy] = useState(false);
  const told = m.notice && `${m.notice.title}. ${m.notice.text}`;
  return (
    <DataRelayLoginPage
      {...PRODUCT}
      brandMark={<ReachMark size="login" />}
      title={m.title}
      busy={busy}
      {...(told && (m.notice?.tone === "critical" ? { errorMessage: told, errorCategory: "failed" as const } : { infoMessage: told }))}
      accountNotice={`${m.address ? `You are at ${m.address}. ` : ""}Accounts are created by an administrator. Never enter the password of an application here.`}
      onSubmit={(typed) => {
        setBusy(true);
        post(SIGN_IN, [...going, ["member", typed.username], ["password", typed.password]]);
      }}
    />
  );
}

/** The first sign-in: the password somebody gave is replaced before anything else opens. */
export function ChoosePassword({ m }: { m: Extract<Model, { page: "password" }> }) {
  const going = useGoing(CHOOSE);
  const [busy, setBusy] = useState(false);
  return (
    <div className="dr-login-canvas">
      <AuthLayout className="dr-login-page" {...PRODUCT} brandMark={<ReachMark size="login" />} showWordmark={false} title={m.title}
        subtitle={`You signed in as ${m.principal?.displayName ?? "a new user"} with a password that somebody gave you. Choose one that only you know.`}>
        <div className="dr-login-page__form reach-stack">
          <PasswordChangeForm
            busy={busy}
            allowPasswordReveal
            guidance="Use 10 to 128 characters."
            {...(m.notice ? { errorCategory: "failed" as const, errorMessage: `${m.notice.title}. ${m.notice.text}` } : {})}
            onSubmit={(typed) => {
              setBusy(true);
              post(CHOOSE, [...going, ["current", typed.currentPassword ?? ""], ["new", typed.newPassword], ["again", typed.confirmPassword]]);
            }}
          />
          {m.logout && <Form form={m.logout} variant="secondary" />}
        </div>
      </AuthLayout>
    </div>
  );
}
