import { authStatus } from "./status";
import { useEffect, useLayoutEffect, useState } from "react";
import { createPortal } from "react-dom";
import type { ReactNode } from "react";
import { Card, StatusBadge } from "@datarelay-labs/foundation";

type Content = { children: ReactNode };
const SLOT = "reach-header-action";
/** The place at the right end of the title line. A page fills it with what it offers first. */
export const HeaderSlot = () => <div id={SLOT} />;
export function HeaderAction({ children }: Content) {
  const [slot, set] = useState<HTMLElement | null>(null);
  useLayoutEffect(() => set(document.getElementById(SLOT)), []);
  return slot && createPortal(children, slot);
}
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
export function StatusPill({
  state,
  label,
}: {
  state?: string;
  label?: string;
}) {
  const status = state && authStatus(state);
  const text = label ?? (status && status.label);
  if (!text) return null;
  const tone = status && status.tone;
  return tone ? (
    <StatusBadge tone={tone}>{text}</StatusBadge>
  ) : (
    <span className="reach-pill">{text}</span>
  );
}
const tones = { connected: "success", ready: "info", action_required: "warning", expired: "critical", unavailable: "neutral" } as const;
/** A state in the words the server gives it: a sign-in, a desktop and a set of functions are not in the same states. */
export function StatePill({ status, label }: { status: keyof typeof tones; label: string }) {
  return <StatusBadge tone={tones[status]}>{label}</StatusBadge>;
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
