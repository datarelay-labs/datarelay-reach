import { useState } from "react";
import { MfaEnrollmentPanel, RecoveryCodesPanel, Button } from "@datarelay-labs/foundation";
import QRCode from "qrcode";
import type { Admin } from "../model";
import { read, write } from "./api";
import { Facts, Field, Panel, submitted, Sure, Told, useArea, useWork } from "./parts";
import { clock } from "./time";

type Factor = { on: boolean; since: string | null; recoveryLeft: number; account: string };
type Setup = { account: string; issuer: string; secret: string; uri: string; until: string; picture: string | null };

/** The person's own second factor, in the steps of Control. The key and the recovery codes are on this page only. */
export function Mfa({ admin }: { admin: Admin }) {
  const { state, error, load } = useArea<Factor>("mfa");
  const { busy, said, work } = useWork();
  const [password, setPassword] = useState("");
  const [setup, setSetup] = useState<Setup | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const time = clock(admin.timezone);
  const start = () => work(async () => {
    const typed = password;
    setPassword("");
    const made = await write<Omit<Setup, "picture">>("mfa/start", { password: typed });
    // Drawn here: the key is not sent to anybody who draws pictures.
    const picture = await QRCode.toDataURL(made.uri, { errorCorrectionLevel: "M", margin: 2, width: 192 }).catch(() => null);
    setSetup({ ...made, picture });
  });
  const confirm = (code: string) => work(async () => {
    const done = await write<{ codes: string[] }>("mfa/confirm", { code });
    setSetup(null);
    setCodes(done.codes);
    await load();
  });
  const copy = () => work(async () => {
    await navigator.clipboard.writeText((codes ?? []).join("\n"));
    return { tone: "success", text: "The codes were copied." };
  });
  return (
    <Panel title="Authenticator app" intro="Signing in to Reach then asks for a code from your phone besides the password. It is off until you turn it on here, and it is for your own account.">
      <Told said={said} />
      {error && <p role="alert">{error}</p>}
      {codes ? (
        <>
          <p><strong>These codes are shown once.</strong> Each opens your account one time when you do not have your phone. Keep them somewhere safe, not on that phone.</p>
          <RecoveryCodesPanel codes={codes} onCopyRequested={() => void copy()} onContinue={() => setCodes(null)} />
        </>
      ) : setup ? (
        <>
          <p>Scan this with an authenticator app, such as Google Authenticator, Microsoft Authenticator or 1Password, and enter the code it shows. On the phone itself, copy the key into the app instead. This has to be done by {time(setup.until)}.</p>
          <MfaEnrollmentPanel busy={busy} onConfirm={(code) => void confirm(code)}
            material={{ accountLabel: setup.account, issuer: setup.issuer, secret: setup.secret, ...(setup.picture ? { qrCode: <img src={setup.picture} width={192} height={192} alt="QR code for the authenticator app" /> } : {}) }} />
          <div><Button variant="secondary" disabled={busy} onClick={() => setSetup(null)}>Cancel</Button></div>
        </>
      ) : state?.on ? (
        <>
          <Facts rows={[["Status", "On"], ["Since", state.since ? time(state.since) : "-"], ["Recovery codes left", String(state.recoveryLeft)]]} />
          <p>{admin.authority === "none"
            ? "To use another phone, ask your administrator to reset it, sign in with your password and turn it on again."
            : "To use another phone, reset your own account in User Management, sign in with your password and turn it on again."}</p>
        </>
      ) : state && (
        <form className="reach-stack" onSubmit={submitted(() => void start())}>
          <Facts rows={[["Status", "Off"]]} />
          <Field label="Your password">
            {(id) => <input id={id} className="dr-input" type="password" autoComplete="current-password" maxLength={128} required value={password} disabled={busy} onChange={(e) => setPassword(e.target.value)} />}
          </Field>
          <div><Button type="submit" disabled={busy || !password}>Set up an authenticator app</Button></div>
        </form>
      )}
    </Panel>
  );
}

export type Seen = { id: string; username: string; mfaRequired: boolean; createdAt: string | null; lastSignInAt: string | null };

/** What the shared list of accounts has no place for: since when, last seen, and the second factor. */
export function SignInFacts({ accounts, timezone, changed }: { accounts: Seen[]; timezone?: string; changed: () => Promise<unknown> }) {
  const { busy, said, work } = useWork();
  const time = clock(timezone);
  return (
    <Panel title="Sign-in details" intro="When each account was made and last signed in, and whether it uses an authenticator app.">
      <Told said={said} />
      <ul className="reach-list">
        {accounts.map((a) => (
          <li key={a.id} className="reach-line">
            <div className="reach-grow">
              <div className="reach-label">{a.username}</div>
              <div className="reach-meta">Created {a.createdAt ? time(a.createdAt) : "before there were accounts"} · Last sign-in {a.lastSignInAt ? time(a.lastSignInAt) : "not recorded yet"} · Authenticator app {a.mfaRequired ? "on" : "off"}</div>
            </div>
            {a.mfaRequired && (
              <Sure label="Reset authenticator" disabled={busy}
                question={`${a.username} is signed out everywhere and signs in with the password alone until the app is set up again. The recovery codes stop working. AI connections and Work go on.`}
                run={() => void work(async () => {
                  await write("mfa/reset", { username: a.username });
                  await changed();
                  return { tone: "success", text: `The authenticator app of ${a.username} was removed.` };
                })} />
            )}
          </li>
        ))}
      </ul>
    </Panel>
  );
}
