import {BlockList, isIP} from "node:net";
import {isSha256} from "./rdp_worker_protocol.mjs";

const fields = new Set(["alias", "host", "port", "certificateSha256"]);
const forbiddenFields = new Set(["username", "password", "secret", "token", "credential", "domain"]);
const maxAddresses = 16;

const invalid = (code, field) => ({ok: false, code, ...(field === undefined ? {} : {field})});
const family = version => version === 6 ? "ipv6" : "ipv4";

function mappedIPv4(address) {
  const canonical = new URL("https://[" + address + "]").hostname;
  const match = /^\[::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})\]$/u.exec(canonical);
  if (!match) return undefined;
  const high = parseInt(match[1], 16);
  const low = parseInt(match[2], 16);
  return [high >> 8, high & 255, low >> 8, low & 255].join(".");
}

function parseCidrs(entries) {
  if (!Array.isArray(entries) || entries.length === 0) return undefined;
  const lists = {4: new BlockList(), 6: new BlockList()};
  for (const entry of entries) {
    const match = typeof entry === "string" && /^([0-9a-f:.]+)\/(\d{1,3})$/iu.exec(entry);
    if (!match) return undefined;
    const [, address, bits] = match;
    const version = isIP(address);
    const prefix = Number(bits);
    if (!version || prefix > (version === 6 ? 128 : 32)) return undefined;
    const mapped = version === 6 && prefix >= 96 && mappedIPv4(address);
    if (mapped) lists[4].addSubnet(mapped, prefix - 96, "ipv4");
    else lists[version].addSubnet(address, prefix, family(version));
  }
  return lists;
}

export const validRdpCidrs = entries => parseCidrs(entries) !== undefined;

const forbidden = parseCidrs([
  "0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4",
  "::/128", "::1/128", "fe80::/10", "ff00::/8",
]);

function addressAllowed(address, allowed) {
  if (typeof address !== "string" || address.includes("%")) return false;
  let version = isIP(address);
  if (!version) return false;
  const mapped = version === 6 && mappedIPv4(address);
  if (mapped) {
    address = mapped;
    version = 4;
  }
  const type = family(version);
  return !forbidden[version].check(address, type) && allowed[version].check(address, type);
}

// Mirrors the worker's connect host grammar.
function isHost(value) {
  return typeof value === "string" && value.length <= 253 && !/[\s%]/u.test(value) &&
    (isIP(value) !== 0 || value.split(".").every(
      label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/iu.test(label)));
}

async function checkTarget(record, {resolve, policy} = {}) {
  if (!record || typeof record !== "object" || Array.isArray(record)) return invalid("BAD_RECORD");

  const keys = Reflect.ownKeys(record);
  const forbiddenKey = keys.find(key => typeof key === "string" && forbiddenFields.has(key.toLowerCase()));
  if (forbiddenKey !== undefined) return invalid("FORBIDDEN_FIELD", forbiddenKey);
  for (const key of keys) {
    if (!fields.has(key)) return invalid("UNKNOWN_FIELD");
    if (!Object.hasOwn(Object.getOwnPropertyDescriptor(record, key), "value")) {
      return invalid("BAD_RECORD", key);
    }
  }

  const alias = Object.hasOwn(record, "alias") ? record.alias : undefined;
  if (typeof alias !== "string" || /\p{Cc}/u.test(alias) ||
      alias.trim().length < 1 || alias.trim().length > 64) return invalid("BAD_ALIAS", "alias");

  const rawHost = Object.hasOwn(record, "host") ? record.host : undefined;
  if (!isHost(rawHost)) return invalid("BAD_HOST", "host");
  const host = rawHost.toLowerCase();
  const port = Object.hasOwn(record, "port") ? record.port : 3389;
  if (!Number.isInteger(port) || port < 1 || port > 65535) return invalid("BAD_PORT", "port");

  const certificateSha256 = Object.hasOwn(record, "certificateSha256") ? record.certificateSha256 : undefined;
  if (certificateSha256 === undefined) return invalid("PIN_REQUIRED", "certificateSha256");
  if (!isSha256(certificateSha256)) return invalid("BAD_PIN", "certificateSha256");

  const allowed = parseCidrs(policy?.allowCidrs);
  if (!allowed) return invalid("ADDRESS_NOT_ALLOWED", "host");

  let addresses = [host];
  if (!isIP(host)) {
    const allowHosts = policy.allowHosts;
    if (allowHosts !== null && (!Array.isArray(allowHosts) || !allowHosts.includes(host))) {
      return invalid("HOST_NOT_ALLOWED", "host");
    }
    try {
      addresses = await resolve(host);
    } catch {
      return invalid("ADDRESS_UNRESOLVED", "host");
    }
    if (!Array.isArray(addresses) || addresses.length === 0) return invalid("ADDRESS_UNRESOLVED", "host");
    if (addresses.length > maxAddresses) return invalid("ADDRESS_NOT_ALLOWED", "host");
  }
  let firstAddress;
  for (const address of addresses) {
    if (!addressAllowed(address, allowed)) return invalid("ADDRESS_NOT_ALLOWED", "host");
    firstAddress ??= address;
  }

  return {ok: true, target: {alias: alias.trim(), host, port, certificateSha256}, address: firstAddress};
}

export async function validateRdpTarget(record, options) {
  const result = await checkTarget(record, options);
  return result.ok ? {ok: true, target: result.target} : result;
}

// Repeat the same checks at dial time and keep the selected address on the private worker channel.
export async function prepareRdpConnect(target, options) {
  const result = await checkTarget(target, options);
  if (!result.ok) return {ok: false, code: result.code};
  const {port, certificateSha256} = result.target;
  return {ok: true, message: {type: "connect", host: result.address, port, certificateSha256}};
}
