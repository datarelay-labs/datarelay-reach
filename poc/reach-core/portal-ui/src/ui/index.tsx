import { useEffect } from "react";
import type { ReactNode } from "react";
import { Card, StatusBadge } from "@datarelay-labs/foundation";

type Content = { children: ReactNode };
export function ContentWidth({
  children,
  prose,
}: Content & { prose?: boolean }) {
  useEffect(() => {
    function outside(event: MouseEvent) {
      for (const menu of document.querySelectorAll<HTMLDetailsElement>(".reach-menu[open]")) {
        if (!menu.contains(event.target as Node)) menu.open = false;
      }
    }
    document.addEventListener("click", outside);
    return () => document.removeEventListener("click", outside);
  }, []);
  return (
    <div
      className={
        prose
          ? "reach-width reach-prose reach-stack"
          : "reach-width reach-stack"
      }
    >
      {children}
    </div>
  );
}
export function PageSection({
  title,
  description,
  action,
  children,
}: Content & {
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <section className="reach-stack">
      <header className="reach-line">
        <h2>{title}</h2>
        {action}
      </header>
      {description && <div className="reach-meta">{description}</div>}
      {children}
    </section>
  );
}
export function Grid({ children, columns }: Content & { columns?: 2 | 3 }) {
  return (
    <div className="reach-grid" data-columns={columns}>
      {children}
    </div>
  );
}
export function StatTile({
  label,
  value,
  detail,
}: {
  label: string;
  value: string;
  detail?: string;
}) {
  return (
    <Card>
      <div className="reach-stack">
        <span className="reach-label reach-meta">{label}</span>
        <strong className="reach-number">{value}</strong>
        {detail && <span className="reach-meta">{detail}</span>}
      </div>
    </Card>
  );
}
export function ItemList({ children }: Content) {
  return <ul className="reach-list">{children}</ul>;
}
export function ListRow({
  title,
  meta,
  status,
  action,
  id,
}: {
  title: ReactNode;
  meta?: ReactNode;
  status?: ReactNode;
  action?: ReactNode;
  id?: string;
}) {
  return (
    <li className="reach-line" id={id}>
      <div className="reach-grow">
        <div className="reach-label">{title}</div>
        {meta && <div className="reach-meta">{meta}</div>}
      </div>
      {status}
      {action}
    </li>
  );
}
export function KeyValueList({ rows }: { rows: [string, string][] }) {
  return (
    <dl className="reach-values">
      {rows.map(([key, value]) => (
        <div key={key}>
          <dt>{key}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}
const states: Record<string, string> = {
  ready: "Ready",
  login_required: "Sign-in needed",
  expired: "Expired",
  none: "Not signed in",
  saved: "Saved · unverified",
  human: "Human control",
  unavailable: "Unavailable",
  unverified: "Unverified",
};
export function StatusPill({
  state,
  label,
}: {
  state?: string;
  label?: string;
}) {
  const text =
    label ?? (state && Object.hasOwn(states, state) ? states[state] : state);
  if (!text) return null;
  const tone =
    state === "ready"
      ? "success"
      : state === "login_required"
        ? "warning"
        : state === "expired"
          ? "critical"
          : undefined;
  return tone ? (
    <StatusBadge tone={tone}>{text}</StatusBadge>
  ) : (
    <span className="reach-pill">{text}</span>
  );
}
export function ActionMenu({ children, label }: Content & { label: string }) {
  return (
    <details className="reach-menu" onKeyDown={event => {
      if (event.key === "Escape" && event.currentTarget.open) {
        event.currentTarget.open = false;
        event.currentTarget.querySelector("summary")?.focus();
      }
    }}>
      <summary title="More" aria-label={`More actions for ${label}`}>•••</summary>
      <div className="reach-stack">{children}</div>
    </details>
  );
}
export function DetailPanel({ children }: Content) {
  return (
    <Card>
      <div className="reach-stack reach-panel">{children}</div>
    </Card>
  );
}
