import assert from "node:assert/strict";
import test from "node:test";
import {validateRdpTarget} from "./rdp_target.mjs";

const certificateSha256 = "a1".repeat(32);
const record = {alias: "  Desk  ", host: "192.0.2.9", certificateSha256};
const policy = {allowCidrs: ["192.0.2.0/24", "2001:db8::/32"], allowHosts: null};
const dnsRecord = {...record, host: "DESK.Example"};
const validate = (patch, options = {policy}) => validateRdpTarget({...record, ...patch}, options);

test("returns exactly four normalized target fields, without resolving literal IPs", async () => {
  let calls = 0;
  const result = await validate({host: "2001:DB8::9"}, {policy, resolve: () => calls++});
  assert.equal(calls, 0);
  assert.deepEqual(result, {
    ok: true,
    target: {alias: "Desk", host: "2001:db8::9", port: 3389, certificateSha256},
  });
  assert.equal((await validate({})).ok, true);
});

test("resolves the lowercase DNS name and keeps resolved addresses out of the target", async () => {
  const result = await validateRdpTarget(dnsRecord, {
    policy,
    async resolve(host) {
      assert.equal(host, "desk.example");
      return ["192.0.2.9", "2001:db8::9"];
    },
  });
  assert.deepEqual(result, {
    ok: true,
    target: {alias: "Desk", host: "desk.example", port: 3389, certificateSha256},
  });
});

test("distinguishes missing and malformed pins", async () => {
  assert.deepEqual(await validateRdpTarget({alias: "Desk", host: record.host}, {policy}),
    {ok: false, code: "PIN_REQUIRED", field: "certificateSha256"});
  for (const pin of ["AB".repeat(32), "a".repeat(63), "g".repeat(64), "", null]) {
    assert.deepEqual(await validate({certificateSha256: pin}),
      {ok: false, code: "BAD_PIN", field: "certificateSha256"});
  }
});

test("checks port boundaries and types", async () => {
  for (const port of [1, 65535]) assert.equal((await validate({port})).target.port, port);
  for (const port of [0, 65536, "3389", 1.5, null, undefined]) {
    assert.deepEqual(await validate({port}), {ok: false, code: "BAD_PORT", field: "port"});
  }
});

test("rejects non-bare addresses and invalid DNS labels", async () => {
  const tooLong = ["a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(62)].join(".");
  for (const host of ["rdp://desk.example", "user@desk.example", "desk.example:3389",
    "desk.example/path", "desk example", "desk.example\n", "", tooLong, "a..b",
    "-desk.example", "a".repeat(64), "fe80::1%eth0", "[2001:db8::1]:3389"]) {
    assert.deepEqual(await validate({host}), {ok: false, code: "BAD_HOST", field: "host"}, host);
  }
});

test("trims aliases and rejects empty, long and control-containing aliases", async () => {
  for (const alias of [" x ", "a".repeat(64)]) {
    assert.equal((await validate({alias})).target.alias, alias.trim());
  }
  for (const alias of [" ", "a".repeat(65), "\tDesk", "Desk\u0085", 12]) {
    assert.deepEqual(await validate({alias}), {ok: false, code: "BAD_ALIAS", field: "alias"});
  }
});

test("rejects extra keys without reading or returning their values", async () => {
  for (const field of ["extra", "Password", "USERNAME", "Secret", "tOkEn", "credential", "DOMAIN"]) {
    let reads = 0;
    const input = Object.defineProperty({...record}, field, {
      get() { reads++; return "SECRET-MARKER"; },
    });
    const error = await validateRdpTarget(input, {policy});
    assert.deepEqual(error, field === "extra" ? {ok: false, code: "UNKNOWN_FIELD"} : {ok: false, code: "FORBIDDEN_FIELD", field});
    assert.equal(reads, 0);
    assert.equal(JSON.stringify(error).includes("SECRET-MARKER"), false);
  }
});

test("defaults to deny and requires literal IPs to match a CIDR of their address family", async () => {
  assert.equal((await validate({}, {policy: {...policy, allowCidrs: []}})).code, "ADDRESS_NOT_ALLOWED");
  assert.equal((await validate({}, {policy: {...policy, allowCidrs: ["192.0.2.0/33"]}})).code, "ADDRESS_NOT_ALLOWED");
  for (const host of ["192.0.3.1", "2001:db9::1"]) {
    assert.equal((await validate({host})).code, "ADDRESS_NOT_ALLOWED");
  }
  assert.equal((await validate({}, {policy: {...policy, allowCidrs: ["::/0"]}})).code, "ADDRESS_NOT_ALLOWED");
  assert.equal((await validate({host: "::FFFF:C000:209"})).ok, true);
  assert.equal((await validate({}, {policy: {...policy, allowCidrs: ["::ffff:192.0.2.0/120"]}})).ok, true);
});

test("rejects DNS when a single resolved address is outside policy", async () => {
  for (const address of ["192.0.3.9", "2001:db9::9", "not-an-ip", undefined]) {
    const result = await validateRdpTarget(dnsRecord, {policy, resolve: () => ["192.0.2.9", address]});
    assert.equal(result.code, "ADDRESS_NOT_ALLOWED");
  }
});

test("requires an exact DNS allowHosts match when a list is provided", async () => {
  for (const allowHosts of [[], ["other.example"], ["*.example"], ["desk.example"]]) {
    let calls = 0;
    const result = await validateRdpTarget(dnsRecord, {
      policy: {...policy, allowHosts},
      resolve: () => { calls++; return ["192.0.2.9"]; },
    });
    const matched = allowHosts.includes("desk.example");
    assert.equal(calls, Number(matched));
    if (matched) assert.equal(result.ok, true);
    else assert.equal(result.code, "HOST_NOT_ALLOWED");
  }
});

test("always rejects prohibited IPv4, IPv6 and mapped IPv6 addresses", async () => {
  const broadPolicy = {...policy, allowCidrs: ["0.0.0.0/0", "::/0"]};
  for (const host of ["127.5.1.1", "169.254.1.1", "224.1.1.1", "0.0.0.0",
    "::1", "fe80::1", "ff02::1", "::", "::ffff:127.0.0.1", "::ffff:7f00:1",
    "::ffff:169.254.1.1", "::ffff:224.1.1.1", "::ffff:0.0.0.0"]) {
    assert.equal((await validate({host}, {policy: broadPolicy})).code, "ADDRESS_NOT_ALLOWED", host);
    const result = await validateRdpTarget(dnsRecord, {policy: broadPolicy, resolve: () => [host]});
    assert.equal(result.code, "ADDRESS_NOT_ALLOWED", host);
  }
});

test("handles failed, empty and over-limit DNS resolution", async () => {
  for (const resolve of [undefined, async () => { throw Error("SECRET-MARKER"); }, () => [], () => null]) {
    assert.deepEqual(await validateRdpTarget(dnsRecord, {policy, resolve}),
      {ok: false, code: "ADDRESS_UNRESOLVED", field: "host"});
  }
  for (const count of [16, 17]) {
    const resolve = () => Array.from({length: count}, (_, index) => "192.0.2." + (index + 1));
    const result = await validateRdpTarget(dnsRecord, {policy, resolve});
    if (count === 16) assert.equal(result.ok, true);
    else assert.equal(result.code, "ADDRESS_NOT_ALLOWED");
  }
});

test("target denials never return or log private record content", async t => {
  const logs = ["log", "info", "warn", "error", "debug"].map(method =>
    t.mock.method(console, method, () => {}));
  const foreign = {
    alias: "Foreign desk label",
    host: "foreign-desk.example",
    certificateSha256,
  };
  const foreignMember = "foreign-member-marker";
  assert.deepEqual(await validateRdpTarget({...foreign, [foreignMember]: "192.0.3.19"}, {policy}),
    {ok: false, code: "UNKNOWN_FIELD"});
  assert.deepEqual(await validateRdpTarget(foreign, {policy, resolve: () => ["192.0.3.19"]}),
    {ok: false, code: "ADDRESS_NOT_ALLOWED", field: "host"});
  assert.deepEqual(await validateRdpTarget(foreign, {
    policy,
    resolve() { throw new Error(`${foreignMember} ${foreign.alias} ${foreign.host} 192.0.3.19`); },
  }), {ok: false, code: "ADDRESS_UNRESOLVED", field: "host"});
  assert.deepEqual(logs.map(log => log.mock.callCount()), [0, 0, 0, 0, 0]);
});
