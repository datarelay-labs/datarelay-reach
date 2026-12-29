// Read-only vector generator for the Rust reach-netproxy decision functions.
// It drives the real Node destination policy (mcp/dp_target.mjs) and the real
// certificate verifier (cert-verify/verifier.mjs) with scripted DNS and TLS
// observations; no socket is opened and no network name is resolved.
import {readFile, writeFile} from "node:fs/promises";
import {pathToFileURL} from "node:url";
import {createHash, X509Certificate} from "node:crypto";
import {createDpTargetPolicy} from "../../mcp/dp_target.mjs";
import {createVerifier} from "../../cert-verify/verifier.mjs";

const leafPem = await readFile(new URL("./netproxy/leaf.pem", import.meta.url), "utf8");
const leaf = new X509Certificate(leafPem);
const leafPin = "sha256//" + createHash("sha256").update(leaf.publicKey.export({type:"spki", format:"der"})).digest("base64");
const otherPin = "sha256//" + createHash("sha256").update("another key").digest("base64");
const zeroPin = "sha256//" + Buffer.alloc(32).toString("base64");

const restricted = {
  allowCidrs: ["10.20.0.0/16", "127.0.0.0/8", "fc00::/7", "64:ff9b:1::/48"],
  allowHosts: ["dp.example.com", "*.corp.example", "10.20.1.5", "127.0.0.1", "pub.example", "v6.example", "xlat.example", "rebound.example", "alias.example", "nx.example", "private.example", "loop.example"],
  approvedPins: {"dp.example.com:443": leafPin, "10.20.1.5:8443": otherPin},
  genericTargets: [{origin: "https://gen.corp.example", pin: leafPin}, {origin: "https://nopin.corp.example"}]
};
// Without a host list every name is acceptable (IPv6 literals cannot appear in a host list).
const open = {...structuredClone(restricted), allowHosts: null};
// A configured generic pin and an approved pin that disagree for one authority.
const conflict = {...structuredClone(restricted), approvedPins: {...restricted.approvedPins, "gen.corp.example:443": otherPin, "nopin.corp.example:443": otherPin}};
const configs = {restricted, open, conflict};

const dns = {
  "dp.example.com": ["93.184.216.34"],
  "pub.example": ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"],
  "v6.example": ["::ffff:93.184.216.34"],
  "xlat.example": ["64:ff9b::7f00:1"],
  "xlat2.example": ["64:ff9b::5db8:d822"],
  "local-xlat.example": ["64:ff9b:1::1"],
  "rebound.example": ["93.184.216.34", "10.99.0.1"],
  "alias.example": ["::ffff:7f00:1"],
  "meta.example": ["169.254.169.254"],
  "ali.example": ["100.100.100.200"],
  "private.example": ["10.20.1.5"],
  "private-denied.example": ["10.30.0.1"],
  "loop.example": ["127.0.0.1"],
  "empty.example": [],
  "gen.corp.example": ["93.184.216.34"],
  "nopin.corp.example": ["93.184.216.34"],
  "untrusted.corp.example": ["93.184.216.34"],
  "x.corp.example": ["93.184.216.35"],
  "multi-v6.example": ["2001:db8::1"],
  "nx.example": "FAIL"
};
const probes = {
  "93.184.216.34|dp.example.com|443": {authorized: false, hostnameOk: false, pin: leafPin},
  "93.184.216.34|pub.example|443": {authorized: true, hostnameOk: true, pin: otherPin},
  "93.184.216.34|v6.example|443": {authorized: true, hostnameOk: false, pin: otherPin},
  "93.184.216.34|gen.corp.example|443": {authorized: false, hostnameOk: false, pin: leafPin},
  "93.184.216.34|nopin.corp.example|443": {authorized: true, hostnameOk: true, pin: otherPin},
  "93.184.216.34|untrusted.corp.example|443": {authorized: false, hostnameOk: false, pin: zeroPin},
  "93.184.216.35|x.corp.example|443": {authorized: true, hostnameOk: true, pin: otherPin},
  "10.20.1.5|10.20.1.5|8443": {authorized: false, hostnameOk: false, pin: otherPin},
  "10.20.1.5|10.20.1.5|443": {authorized: false, hostnameOk: false, pin: otherPin},
  "10.20.1.5|private.example|443": {authorized: true, hostnameOk: true, pin: otherPin},
  "127.0.0.1|127.0.0.1|443": {authorized: true, hostnameOk: true, pin: otherPin},
  "127.0.0.1|loop.example|443": {authorized: true, hostnameOk: true, pin: otherPin},
  "::1|::1|443": {authorized: false, hostnameOk: false, pin: otherPin},
  "127.0.0.1|alias.example|443": {authorized: true, hostnameOk: true, pin: otherPin},
  "93.184.216.34|bad-pin.example|443": {authorized: true, hostnameOk: true, pin: "not a pin"},
  "93.184.216.34|timeout.example|443": "FAIL"
};

const sample = {
  dp: [
    "dp.example.com", "https://dp.example.com", "https://dp.example.com/", "https://dp.example.com:443", "dp.example.com:443",
    "DP.EXAMPLE.COM", "dp.example.com.", "https://dp.example.com/x", "https://dp.example.com/?a=1", "https://dp.example.com/#f",
    "https://user@dp.example.com", "http://dp.example.com", "", "dp example.com", "dp.example.com:0", "dp.example.com:65536", "dp.example.com:99999",
    "pub.example", "v6.example", "xlat.example", "xlat2.example", "local-xlat.example", "rebound.example", "alias.example", "meta.example",
    "ali.example", "private.example", "private-denied.example", "loop.example", "empty.example", "nx.example", "10.20.1.5:8443", "10.20.1.5",
    "127.0.0.1", "[::1]", "::1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "100.100.100.200", "[fe80::1]", "[fd00:ec2::254]",
    "[::ffff:127.0.0.1]", "93.184.216.34", "unknown.example", "bad-pin.example", "timeout.example", "gen.corp.example", "x.corp.example",
    "https://[::1]/", "-bad.example", "a..b.example", "a".repeat(300), "dp.example.com\n", "dp.example.com ", "multi-v6.example"
  ],
  generic: ["gen.corp.example", "https://gen.corp.example", "https://gen.corp.example/", "nopin.corp.example", "https://nopin.corp.example",
    "untrusted.corp.example", "https://untrusted.corp.example", "dp.example.com", "https://dp.example.com", "x.corp.example"],
  site: ["https://dp.example.com", "https://dp.example.com/", "https://dp.example.com:443", "https://dp.example.com/x", "dp.example.com",
    "https://pub.example", "https://gen.corp.example", "https://nopin.corp.example", "https://untrusted.corp.example", "https://x.corp.example",
    "https://10.20.1.5:8443", "https://10.20.1.5", "https://127.0.0.1", "https://[::1]", "https://DP.example.com", "https://dp.example.com\\x",
    "https://rebound.example", "https://meta.example", "https://bad-pin.example", "https://timeout.example"]
};
const destinations = [
  "93.184.216.34", "10.20.1.5", "10.30.0.1", "127.0.0.1", "::1", "169.254.169.254", "fe80::1", "::", "0.0.0.0", "100.64.0.1",
  "100.100.100.200", "192.168.1.1", "172.16.0.1", "172.32.0.1", "198.51.100.1", "203.0.113.9", "2001:db8::1", "fc00::1", "fd12::1", "ff02::1",
  "::ffff:127.0.0.1", "::ffff:7f00:1", "::ffff:93.184.216.34", "64:ff9b::7f00:1", "64:ff9b::5db8:d822", "64:ff9b:1::1", "64:ff9b::", "64:ff9b::1",
  "pub.example", "v6.example", "xlat.example", "xlat2.example", "local-xlat.example", "rebound.example", "alias.example", "meta.example",
  "private.example", "private-denied.example", "loop.example", "empty.example", "nx.example", "dp.example.com"
];

function policy(name) {
  return createDpTargetPolicy({
    ...structuredClone(configs[name]),
    resolve: async hostname => {
      const answer = dns[hostname];
      if (answer === undefined || answer === "FAIL") throw new Error("NXDOMAIN");
      return [...answer];
    },
    probe: async (ip, hostname, port) => {
      const answer = probes[ip + "|" + hostname + "|" + port];
      if (answer === undefined || answer === "FAIL") throw new Error("unreachable");
      return {...answer};
    }
  });
}

const outcome = async run => {
  try { return {ok: await run()}; }
  catch (error) { return {err: error?.code ?? "CONFIG"}; }
};

export async function policyVectors() {
  const validate = [], resolve = [];
  for (const config of Object.keys(configs)) {
    const p = policy(config);
    for (const [mode, inputs] of Object.entries(sample)) {
      for (const input of inputs) {
        const fn = {dp: p.validate, generic: p.validateGeneric, site: p.validateSite}[mode];
        validate.push({config, mode, input, expect: await outcome(async () => ({...await fn(input)}))});
      }
    }
    for (const host of destinations) {
      for (const publicContext of [false, true]) {
        for (const all of [false, true]) {
          resolve.push({config, host, publicContext, all,
            expect: await outcome(() => p.resolveDestination(host, {publicContext, all}))});
        }
      }
    }
  }
  return {configs, dns, probes, validate, resolve};
}

const origin = "https://synthetic.invalid";
export async function verifierVectors() {
  const verifier = createVerifier(origin, leafPin);
  const wrong = createVerifier(origin, otherPin);
  const start = Date.parse(leaf.validFrom), end = Date.parse(leaf.validTo);
  const clocks = {inside: start + 86400000, before: start - 1000, after: end + 1000};
  const decisions = [];
  const realNow = Date.now;
  try {
    for (const [clockName, now] of Object.entries(clocks)) {
      Date.now = () => now;
      for (const [verifierName, v] of [["match", verifier], ["mismatch", wrong]]) {
        for (const hostname of ["synthetic.invalid", "other.invalid"]) {
          for (const errorCode of [0, -200, -202, -201, -204, -205, -207, -208, -210, -213, -2, -100, 7]) {
            decisions.push({clock: clockName, pin: verifierName, hostname, errorCode,
              expect: v.decision({hostname, errorCode, certificate: {data: leafPem}})});
          }
        }
      }
    }
    Date.now = () => clocks.inside;
    for (const [name, certificate] of [["missing", undefined], ["not-a-string", {data: 1}], ["garbage", {data: "not a certificate"}],
      ["oversize", {data: "A".repeat(131073)}], ["empty", {data: ""}]]) {
      decisions.push({clock: "inside", pin: "match", hostname: "synthetic.invalid", errorCode: -200, certificate: name,
        expect: verifier.decision({hostname: "synthetic.invalid", errorCode: -200, certificate})});
    }
  } finally { Date.now = realNow; }
  const spki = createHash("sha256").update(leaf.publicKey.export({type: "spki", format: "der"})).digest("hex");
  const allows = [
    "https://synthetic.invalid/", "https://synthetic.invalid/a?b=1", "https://synthetic.invalid:443/", "https://synthetic.invalid:8443/",
    "https://other.invalid/", "http://synthetic.invalid/", "wss://synthetic.invalid/socket", "wss://synthetic.invalid:8443/socket",
    "ws://synthetic.invalid/", "https://user@synthetic.invalid/", "https://user:pw@synthetic.invalid/", "wss://user@synthetic.invalid/",
    "not a url", "", "https://SYNTHETIC.invalid/", "https://synthetic.invalid.evil/", "ftp://synthetic.invalid/"
  ].map(url => ({url, expect: verifier.allows(url)}));
  const constructors = [
    [origin, leafPin], ["https://synthetic.invalid/", leafPin], ["http://synthetic.invalid", leafPin], ["https://synthetic.invalid/path", leafPin],
    ["https://synthetic.invalid?x=1", leafPin], ["https://synthetic.invalid#x", leafPin], ["https://u@synthetic.invalid", leafPin],
    ["https://synthetic.invalid:0", leafPin], ["https://synthetic.invalid:8443", leafPin], ["https://[::1]:8443", leafPin],
    ["https://synthetic.invalid", "sha256//short"], ["https://synthetic.invalid", "sha1//" + leafPin.slice(8)], ["https://synthetic.invalid", ""],
    ["https://synthetic.invalid", leafPin.slice(0, -2) + "B="], ["https://synthetic. invalid", leafPin]
  ].map(([o, pin]) => {
    try { createVerifier(o, pin); return {origin: o, pin, expect: "ok"}; }
    catch { return {origin: o, pin, expect: "refused"}; }
  });
  return {origin, pin: leafPin, otherPin, spkiSha256Hex: spki, validFromMs: start, validToMs: end, clocks, decisions, allows, constructors};
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  for (const [name, generate] of [["netproxy-policy", policyVectors], ["netproxy-verifier", verifierVectors]]) {
    await writeFile(new URL("./" + name + ".vectors.json", import.meta.url), JSON.stringify(await generate(), null, 2) + "\n");
  }
}
