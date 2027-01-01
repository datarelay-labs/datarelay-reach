import { useRef, useState } from "react";
import type { Block } from "../model";
import { KeyValueList } from "./index";
import { lastRequest, localDateTime, useNow, type Identity } from "./work";

export function WorkIdentity({ identity, id, label, rows }: {
  identity: Identity; id: string; label: string; rows: [string, string][];
}) {
  const details = useRef<HTMLDetailsElement>(null);
  const code = useRef<HTMLElement>(null);
  const [feedback, set] = useState("");
  async function copy() {
    try {
      await navigator.clipboard.writeText(id);
      set("Copied");
    } catch {
      details.current!.open = true;
      const range = document.createRange();
      range.selectNodeContents(code.current!);
      const selection = getSelection();
      selection?.removeAllRanges();
      selection?.addRange(range);
      set("Press Ctrl+C");
    }
  }
  return <>
    <div className="reach-line">
      <span className="reach-start" title={identity.full}>{identity.line}</span>
      {identity.short && <>
        <button type="button" className="reach-work-id" onClick={copy}
          aria-label={"Copy Work ID for " + label}>{identity.short}</button>
        <span role="status">{feedback}</span>
      </>}
    </div>
    <details ref={details}>
      <summary>Details</summary>
      <div>Work ID <code ref={code}>{id}</code></div>
      <KeyValueList rows={[["Started", identity.full], ...rows]} />
    </details>
  </>;
}

export function WorkFacts({ block, identity, desktops }: {
  block: Block; identity: Identity; desktops: string[];
}) {
  const work = block.work!;
  const now = useNow();
  const browsers = block.browsers ?? [];
  return <>
    <WorkIdentity identity={identity} id={work.id} label={work.label} rows={[
      ["Generation", String(work.generation)],
      ["Last used", localDateTime(work.last_used_ms)],
      ...browsers.map(({site, control}, i): [string,string] => [`Browser ${i + 1} · ${site}`, control]),
    ]} />
    <div>{lastRequest(work.last_used_ms, now)}</div>
    {browsers.map(({site, control, native}, i) => {
      const owner = control.startsWith("Human") ? "You have control"
        : control.startsWith("AI") ? "AI has control" : control;
      return <div key={i}>Browser · {site} · {owner} · Native API {native}</div>;
    })}
    {desktops.map((title,i) => <div key={i}>You have control · {title}</div>)}
  </>;
}
