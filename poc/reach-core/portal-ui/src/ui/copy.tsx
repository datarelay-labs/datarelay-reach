import { useRef, useState } from "react";
import { Button } from "@datarelay-labs/foundation";

/** A value to copy, for a person who may have no clipboard access from the page. */
export function CopyField({ value, id, button }: { value: string; id?: string; button?: string }) {
  const code = useRef<HTMLElement>(null);
  const [feedback, set] = useState("");
  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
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
    <>
      <div className="reach-line">
        <code className="reach-field reach-grow" ref={code} id={id}>{value}</code>
        <Button id={button} onClick={copy}>Copy</Button>
      </div>
      <span id={button && "copy-status"} role="status">{feedback}</span>
    </>
  );
}
