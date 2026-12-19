import {createHash} from "node:crypto";
import {isIP} from "node:net";
import {isAbsolute} from "node:path";
import {validateRdpTarget, validRdpCidrs} from "../rdp/rdp_target.mjs";
import {isSha256} from "../rdp/rdp_worker_protocol.mjs";
import {openRdpSession} from "../rdp/rdp_session_link.mjs";

const invalid = () => new Error("INVALID_RDP_CONFIG");
const exact = (value, keys) => value && Object.getPrototypeOf(value) === Object.prototype &&
  Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const path = value => typeof value === "string" && isAbsolute(value) && !/\p{Cc}/u.test(value);
const capacityLimit = value => Number.isSafeInteger(value) && value > 0 && value <= 2_147_483_647;

export function parseDesktopRuntime(raw) {
  if (raw === undefined) return undefined;
  if (!exact(raw, ["worker","workerSha256","directory","capacity","memberCapacity"]) ||
      !path(raw.worker) || !path(raw.directory) || !isSha256(raw.workerSha256) ||
      !capacityLimit(raw.capacity) || !capacityLimit(raw.memberCapacity) || raw.memberCapacity > raw.capacity)
    throw invalid();
  return Object.freeze({...raw});
}

export async function createDesktopTargets(raw, members) {
  if (raw === undefined) return undefined;
  if (!exact(raw, ["allowCidrs","targets"]) || !validRdpCidrs(raw.allowCidrs) ||
      !Array.isArray(raw.targets) || raw.targets.length > 16) throw invalid();

  const policy = {allowCidrs:[...raw.allowCidrs]};
  const byMember = new Map(members.map(member => [member, []]));
  const privateTargets = new WeakMap();
  for (const entry of raw.targets) {
    if (!exact(entry, ["alias","host","port","certificateSha256","members"]) ||
        typeof entry.host !== "string" || !isIP(entry.host) ||
        !Array.isArray(entry.members) || entry.members.length === 0 ||
        new Set(entry.members).size !== entry.members.length ||
        entry.members.some(member => !byMember.has(member))) throw invalid();

    const {members:allowed, ...record} = entry;
    const result = await validateRdpTarget(record, {policy});
    if (!result.ok) throw invalid();
    const {alias} = result.target;
    const normalized = alias.toLowerCase();
    const row = Object.freeze({target_id:createHash("sha256").update(normalized).digest("hex"), alias});
    privateTargets.set(row, result.target);
    for (const member of allowed) {
      const rows = byMember.get(member);
      if (rows.some(candidate => candidate.target_id === row.target_id)) throw invalid();
      rows.push(row);
    }
  }
  const empty = Object.freeze([]);
  for (const rows of byMember.values()) Object.freeze(rows);

  function forMember(member) {
    return byMember.get(member) ?? empty;
  }
  return Object.freeze({
    forMember,
    resolve(member, selector) {
      if (typeof selector !== "string") return null;
      const rows = forMember(member);
      return rows.find(row => row.target_id === selector) ??
        rows.find(row => row.alias.toLowerCase() === selector.toLowerCase()) ?? null;
    },
    fingerprintPrefix(member, target) {
      if (forMember(member).includes(target)) return privateTargets.get(target).certificateSha256.slice(0,12);
    },
    open(supervisor, member, target, {onEvent} = {}) {
      if (!forMember(member).includes(target)) throw new Error("CONNECT_FAILED");
      return openRdpSession({supervisor, member, target:target.target_id, policy,
        validatedTarget:privateTargets.get(target), onEvent});
    }
  });
}
