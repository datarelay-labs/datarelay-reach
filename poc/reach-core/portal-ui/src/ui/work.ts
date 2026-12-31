import type { DesktopSession, Work } from "../model";
import { clock, zone } from "../admin/time";

export type Identity = { line: string; full: string; short?: string };

export function localDateTime(ms: number, timeZone?: string) {
  return clock(timeZone)(ms);
}

/** A Work without a call is waiting for its AI client. That is not the same as broken, and reads differently. */
export function idle(last?: number, now = Date.now()) {
  if (!last) return undefined;
  const minutes = Math.floor((now - last) / 60000);
  if (minutes < 1) return "Working now";
  const time = minutes < 120 ? `${minutes} min` : minutes < 2880 ? `${Math.floor(minutes / 60)} hours` : `${Math.floor(minutes / 1440)} days`;
  return `Idle for ${time}, waiting for your AI client`;
}

// Count distinct Works, even when one Work appears under several targets.
export function workIdentity(items: (Work | DesktopSession)[], now = Date.now(), timeZone = zone()) {
  const identities = new Map<string, Identity>();
  if (!items.length) return identities;
  const date = new Intl.DateTimeFormat("en-GB", {dateStyle: "medium", timeZone});
  const time = new Intl.DateTimeFormat("en-GB", {timeStyle: "short", hourCycle: "h23", timeZone});
  const today = date.format(now);
  const groups = new Map<string, string[]>();
  for (const item of items) {
    const id = "id" in item ? item.id : item.work_id;
    if (identities.has(id)) continue;
    const label = "label" in item ? item.label : item.work_label;
    const { created_ms: start, client } = item;
    const day = date.format(start);
    const line = "Started " + (day === today ? "" : day + ", ") + time.format(start)
      + (client ? " · " + client : "");
    identities.set(id, {line, full: localDateTime(start, timeZone)});
    const key = JSON.stringify([label, line]);
    const group = groups.get(key) ?? [];
    group.push(id);
    groups.set(key, group);
  }
  for (const ids of groups.values()) {
    if (ids.length < 2) continue;
    for (const id of ids) {
      identities.get(id)!.short = id.match(/^ws_[a-f0-9]{8}/)?.[0];
    }
  }
  return identities;
}
