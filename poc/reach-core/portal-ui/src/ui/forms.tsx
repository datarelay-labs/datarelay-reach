import { createContext, useContext, useId } from "react";
import { Button, StatusBadge, TextField } from "@datarelay-labs/foundation";
import type { Block, Post } from "../model";

/** Where a person was going when they had to sign in. It stays in the page and never enters the model. */
export type Continuation = { action: string; name: string; value: string };
export const Continuations = createContext<Continuation[]>([]);

export function Form({
  form: f,
  variant,
  label,
  note = f.note,
  newTab,
  onSubmit,
}: {
  note?: string;
  form: Post;
  /** Open the response (a trusted sign-in viewer) beside this page, not over it. */
  newTab?: boolean;
  onSubmit?: () => void;
  variant?: Post["submit"]["variant"];
  label?: string;
}) {
  const noteId = useId();
  const going = useContext(Continuations).filter((x) => x.action === f.action);
  return (
    <form
      className="reach-stack"
      aria-label={f.submit.label}
      aria-describedby={note ? noteId : undefined}
      method={f.method}
      action={f.action}
      target={newTab ? "_blank" : undefined}
      onSubmit={onSubmit}
    >
      {going.filter(({ name }) => !f.fields.some((x) => x.name === name)).map(({ name, value }) => (
        <input key={name} type="hidden" name={name} value={value} />
      ))}
      {f.fields.map((x) => (
        <input key={x.name} type="hidden" {...x} />
      ))}
      {f.inputs?.map(({ label, name, required, value }) =>
        ["alias", "origin"].includes(name) ? (
          <label key={name} className="dr-field">
            <span className="dr-field__label">{label}</span>
            <textarea
              className="dr-input"
              name={name}
              rows={1}
              required={required}
              defaultValue={value}
              maxLength={name === "alias" ? 300 : undefined}
              onKeyDown={event => {
                if (event.key === "Enter" && !event.nativeEvent.isComposing) {
                  event.preventDefault();
                  event.currentTarget.form?.requestSubmit();
                }
              }}
              onInput={({currentTarget}) => {
                // Preserve single-line registration values on paste.
                if (currentTarget.value.includes("\n"))
                  currentTarget.value = currentTarget.value.replace(/[\r\n]/g, "");
              }}
            />
          </label>
        ) : ["origins", "dp"].includes(name) ? (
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
            required={required}
            defaultValue={value}
          />
        ),
      )}
      {note && <div id={noteId}>{note}</div>}
      {f.confirm && (
        <label className="reach-confirm">
          <input aria-describedby={note ? noteId : undefined} required type="checkbox" name={f.confirm.name} value="yes" />
          {f.confirm.label}
        </label>
      )}
      <Button
        type="submit"
        variant={f.dangerous || f.confirm ? "danger" : (variant ?? f.submit.variant)}
      >
        {label ?? f.submit.label}
      </Button>
    </form>
  );
}
export function Section({ data: b }: { data: Block }) {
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
          <Form key={i} form={f} variant="secondary" />
        ))}
      </div>
    </section>
  );
}
