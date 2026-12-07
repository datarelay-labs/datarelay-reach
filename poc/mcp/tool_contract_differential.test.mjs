import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {mkdtemp, rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {test} from "node:test";
import {Client} from "@modelcontextprotocol/sdk/client/index.js";
import {InMemoryTransport} from "@modelcontextprotocol/sdk/inMemory.js";
import {AjvJsonSchemaValidator} from "@modelcontextprotocol/sdk/validation/ajv";
import {createBrowserNavigation} from "../browser/playwright_navigation.mjs";
import {dpBrowserSurfaces} from "../browser/dp_browser_surfaces.mjs";
import {createEffectGate} from "../browser/effect_gate.mjs";
import {createSessionArtifacts} from "../browser/session_artifacts.mjs";
import {browserTools} from "./browser_tools.mjs";
import {browserTools as reviewedTools} from "./dp_browser_tools.mjs";
import {createBrowserMcpServer} from "./browser_mcp_server.mjs";
import {createBrowserWorkspace} from "./browser_workspace.mjs";

const origin = "https://fixture.invalid";
const id = "00000000-0000-4000-8000-000000000001";
const hash = value => createHash("sha256").update(value).digest("hex");
const object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const sampleString = (schema, key) => ({
  revision: id, ref: id, since: id, cursor: id, row_cursor: id, target_ref: id,
  path: "/", url: origin + "/", index: "aella-ser-fixture", upload_id: id, mime_type: "text/plain",
  sha256: hash(""), data_base64: "", effect_id: "fixture"
})[key] ?? (schema.pattern ? "a" : "x");

function minimal(schema, key) {
  if ("const" in schema) return schema.const;
  if (schema.enum) return schema.enum[0];
  if (schema.anyOf || schema.oneOf && !schema.properties)
    return minimal((schema.anyOf ?? schema.oneOf)[0], key);
  switch (schema.type) {
    case "object":
      return Object.fromEntries((schema.required ?? []).map(name => [name, minimal(schema.properties[name], name)]));
    case "array":
      return Array.from({length: schema.minItems ?? 0}, () => minimal(schema.items, key));
    case "integer":
    case "number": return Math.max(schema.minimum ?? 0, Math.min(0, schema.maximum ?? 0));
    case "boolean": return true;
    default: return sampleString(schema, key);
  }
}

// Discriminators select which optional fields belong in the seed. The mutations
// below then probe those fields both in and out of their schema branches.
const branchFields = {
  observe: {region: ["ref", "revision"], content: ["revision"]},
  act_ref: {fill: ["text"], type: ["text"], choose: ["text"], press: ["key"],
    check: ["checked"], drag: ["target_ref"], slide: ["value"], upload: ["file_ids"],
    request_effect: ["effect_id"], execute_effect: ["effect_id"]},
  act_point: {drag: ["to"]},
  navigate: {dashboard_detail: ["id", "view"], alert_detail: ["id", "index"], case_detail: ["id"]},
  capture: {viewport: ["resolution"], region: ["rect"], tile: ["rect"], element: ["revision", "ref"]}
};

function discriminatorFor(operation, schema) {
  if (operation === "navigate") return "surface";
  return ["kind", "view"].find(key => schema.properties[key]?.enum);
}

function seeds(operation, schema) {
  const base = minimal(schema);
  if (operation === "navigate" && schema.properties.url)
    return [{...base, path: "/"}, {...base, url: origin + "/"}];
  if (operation === "ready")
    return [base, {...base, wait_ms: 0}];
  const discriminator = discriminatorFor(operation, schema);
  if (!discriminator) return [base];
  return schema.properties[discriminator].enum.map(value => ({
    ...base, [discriminator]: value,
    ...Object.fromEntries((branchFields[operation]?.[value] ?? [])
      .filter(key => schema.properties[key]).map(key => [key, minimal(schema.properties[key], key)]))
  }));
}

function* mutations(schema, value, key, fields = null, discriminator = null) {
  if (schema.enum) yield* schema.enum;
  if (schema.const !== undefined) yield schema.const;
  for (const branch of schema.anyOf ?? []) {
    const seed = minimal(branch, key);
    yield seed;
    yield* mutations(branch, seed, key);
  }
  if (!schema.type) return;
  yield null;
  if (schema.type === "object") {
    yield {...value, extra: true};
    for (const [name, property] of Object.entries(schema.properties)) {
      if (fields && !fields.has(name)) continue;
      const {[name]: old, ...rest} = value;
      if (name in value) yield rest;
      if (name === discriminator) {
        if (value[name] === property.enum[0]) yield {...value, [name]: null};
        continue;
      }
      const seed = old ?? minimal(property, name);
      yield {...value, [name]: seed};
      for (const replacement of mutations(property, seed, name))
        yield {...value, [name]: replacement};
    }
  }
  if (schema.type === "array") {
    const item = value[0] ?? minimal(schema.items, key);
    const items = schema.items.enum ?? [item];
    for (const length of new Set([0, 1, schema.minItems, schema.minItems - 1, schema.maxItems, schema.maxItems + 1])) {
      if (Number.isInteger(length) && length >= 0)
        yield Array.from({length}, (_, index) => items[index % items.length]);
    }
    for (const replacement of mutations(schema.items, item, key)) yield [replacement, ...value.slice(1)];
  }
  if (schema.type === "string") {
    yield "";
    for (const length of [schema.minLength, schema.minLength - 1, schema.maxLength, schema.maxLength + 1]) {
      if (!Number.isInteger(length) || length < 0) continue;
      const prefix = key === "path" ? "/" : key === "url" ? origin + "/" : "";
      if (length >= prefix.length) yield prefix.padEnd(length, "a");
    }
    if (schema.pattern) yield "!";
  }
  if (["integer", "number"].includes(schema.type)) {
    yield 0;
    yield 0.5;
    for (const bound of [schema.minimum, schema.maximum]) {
      if (bound === undefined) continue;
      const outside = bound === schema.minimum ? bound - 1 : bound + 1;
      yield bound;
      if (Number.isFinite(outside) && outside !== bound) yield outside;
    }
  }
  if (schema.type === "boolean") yield false;
}

function targeted(operation, schema) {
  switch (operation) {
    case "navigate": return [{surface: "page", path: "/"}, {surface: "page", path: "/", url: origin + "/"},
      {surface: "page", url: "https://foreign.invalid/"}];
    case "observe": return [{view: "interactive", since: id, cursor: id}, {view: "content", offset: 0}];
    case "act_ref": {
      const ref = {revision: id, ref: id};
      return [
        {...ref, kind: "press", key: "a", modifiers: ["Control"]},
        {...ref, kind: "press", key: "c", modifiers: ["Control"]},
        {...ref, kind: "press", key: "Enter", modifiers: ["Shift", "Shift"]},
        {...ref, kind: "upload", file_ids: [id], drop: true},
        {...ref, kind: "upload", file_ids: ["a".repeat(36)]},
        {...ref, kind: "fill", text: "\n"}
      ];
    }
    case "ready": return [{...minimal(schema), wait_ms: 0, quiet_ms: 0},
      {...minimal(schema), wait_ms: 0, witnesses: [{role: "tab", name: "Tab", selected: true}]}];
    case "capture": return [
      {kind: "element", control: "search"},
      {kind: "element", resolution: "fhd", revision: id, ref: id},
      {kind: "region", rect: {x: 2147483648, y: 0, width: 1, height: 1}}
    ];
    case "file_put": return [{...minimal(schema), mime_type: "invalid"},
      {...minimal(schema), name: "\n"}, {...minimal(schema), data_base64: "!"}];
    default: return [];
  }
}

function examples(operation, schema) {
  if (operation !== "batch") {
    return [
      ...seeds(operation, schema).flatMap((seed, index) => {
        const discriminator = discriminatorFor(operation, schema);
        const fields = discriminator && index > 0
          ? new Set([...Object.keys(seed), ...(operation === "observe" ? {
            interactive: ["since", "cursor"], content: ["offset"], rows: ["table", "row_cursor", "limit"]
          }[seed.view] ?? [] : []), ...(operation === "act_ref" && seed.kind === "press" ? ["modifiers"] : [])])
          : null;
        return [seed, ...mutations(schema, seed, undefined, fields, discriminator)];
      }),
      ...targeted(operation, schema)
    ];
  }
  const branches = schema.properties.steps.items.oneOf;
  const first = {op: "navigate", args: {surface: "page", path: "/"}};
  return [{steps: [first, {...first, args: {}}]}, {steps: [null]}, ...mutations(schema, {steps: [first]}),
    ...branches.flatMap(({properties: {op, args, expect}}) => {
      const wrap = step => ({steps: [{op: op.enum[0], ...step}]});
      const input = seeds(op.enum[0], args)[0];
      const target = minimal(expect);
      return [
        ...examples(op.enum[0], args).map(args => wrap({args})),
        wrap({args: input, expect: target}),
        ...Array.from(mutations(expect, target), expect => wrap({args: input, expect})),
        wrap({}), {steps: [{args: input}]}, wrap({args: input, extra: true})
      ];
    })
  ];
}

// Encode repeated characters losslessly to keep exact input witnesses readable.
function witness(input) {
  if (typeof input === "string" && input.length > 100) {
    const last = input.at(-1);
    let start = input.length - 1;
    while (start > 0 && input[start - 1] === last) start--;
    if (input.length - start >= 80)
      return {$prefix: input.slice(0, start), $repeat: last, $count: input.length - start};
  }
  if (Array.isArray(input)) return input.map(witness);
  if (object(input)) return Object.fromEntries(Object.keys(input).sort().map(key => [key, witness(input[key])]));
  return input;
}

// Each SHA-256 entry freezes one exact [Ajv verdict, UI status, input] tuple.
// D5_MEASUREMENT prints the input witnesses and verdicts for review.
// Each SHA-256 entry freezes one exact [Ajv verdict, UI status, input] tuple.
// D5_MEASUREMENT prints the input witnesses and verdicts for review.
const known = Object.freeze({
  // Raw UI treats null as the no-argument sentinel and expects no empty object.
  "universal/browser_snapshot": [
    "58ca17bd8b05cb3432c9fbd798ee5652451da06a0d75d1d14116df010e301446",
    "7be769ad21c779b6711c0956e7abd14543a85d9bd063d5fc2ee384a4b9221035",
  ],
  // The schema caps length while the validator requires an opaque token.
  "universal/browser_inspect_ref": [
    "a916030def59a3e6644e539200846fd02b6e5e06b7f5d54edfb1d1eabfa4944b",
    "bffa0b8b4786a331111924d81d25d2a1303313951b7fe10a9439c28ff84d2701",
  ],
  // Action-specific exact keys, required operands and token/text rules differ.
  "universal/browser_act_ref": [
    "0525e2d89dd6c0c82d76c5a2bdaf3b255415f5439457a07ad4d333b3c84023f1",
    "0f04f0086a720ec3e5d4ad4c4809e56aa3e52e9d6cd04a747c8dd55165a04f95",
    "10060c7277e256a4845ab57f206602192a33ab3fc02f12bc1bf460449f9f5684",
    "10fb0fa6954142187df7e8f1f1dcfc02bfe09b8994bcf490922e2c987b7ca836",
    "121b9dc4ff01a2efede0be2ebcd49c3ebb6fc2b7be1ca62756600c20fc04b334",
    "1d6b99b6fa0890c3226fa350d2f1ad47b16f74214cbd8469922230c581b099f2",
    "1e426b9e1bdcbf6ceb6ed1b497714a45f3e74596afc4969a06a93a3a89f25754",
    "1f21c4020b70ac5f207fbf5cbf3c38ab4289c342ca3e94465f5307ccc3f1c2b3",
    "206401f94d2a686b20d4f36f8aea5da1ec44bb2be742d586125282b74f7aa835",
    "237bfac9b8151f7e6e13b65c2300e49c4d4acf8d1d885182835729ff127f3241",
    "23b3cd9eb596addecd9bdcf34f5b7f4805d58786003a2982c476812501069e3d",
    "2945048f4e68ce2987371b17ba8284a6a38c3a6422b04f010c44ffba3e06adde",
    "2d05641e6ecc36bd6d7458820ddbf2da659fbea4b91ebff25238b66edfcd7088",
    "2e733a69c87704354adf0b5671479aa72f07d4ba185fd2e2c7338110a1950924",
    "309c69627c31034f3f454bda0b8759d2633bfa895dd865e42cf1b8c00e4cfdb5",
    "33066c2c6654e4654fd1374d2463e2b947e51252515bd209328f1fdaa655a2cf",
    "350601d57208de997ba544d01a39195f89c0b4a108364b7aea062a6485601fcc",
    "391853dd3af35d18326fa8a27f5371215301c07e688f8a2a586fef79bad7f805",
    "39ec7b8d5c3e664b905af55cd4499e49d35aabbc81d47693c5964b173aaa702a",
    "3d9e3ea7ea4ccf12a414017a2233f0aff06e88b6c1699e904a655857cb8ce977",
    "490c7a2e7c548fdcb6e7387d24c9c2ac12a659beb0c8366f912aeffd214239c5",
    "4c538b7b2ad476bf26cc0f839479a7f4f093ca733542cbe372ff6c0f9f06f216",
    "4cb9bef95642d245419c5cb89d8ef0806756e99d177e2bdb82cd37d2e2070086",
    "5068914cf1f454300327a6e798fa4a73371f489381f2ac9d72329bc9944e105e",
    "51aa11a97208325e0c1558f47fdd0c5f29d8a897938a8c70abd36b0b55a17b03",
    "5b0885c74e062ce8a7c113a6972d7c2aef7fc25a5b313581d4b18f252c063952",
    "5d28adac4b8cad1c0e4c9b2de7ab97ee8de1726fb03e1aa9aa740fe6c19981e0",
    "603fc5ef16e2cc8a7f372b7c9daf3535bb0cbad89549da6655541589e102a6c4",
    "609267e684dd6141f6ccc22e46d7136b639025e78cacf96647767b2e9b3dcd6c",
    "6458ea918e4dd3886e679401545db6f8d25540f2841d4e4b76f8c99ee0fb3ace",
    "654a87e25d0c25259a96bc7b344dc90df00e3e60d55f518084f10f97f811cfd2",
    "6fa65f8071a0a415409ff80ded46961b985c42807f4dfd656672569b16b2ec64",
    "715b8316d7d1002b3013313182a2dc7dd40e7469aeb127de05757682d6842e09",
    "717c47a35d241962265d8ec6d8c72282969a7872b30372b414c65b30baba681e",
    "73818a6893aa8749f5155e8dd098a79b8237efe5cec0fc542290eb22672f5cb8",
    "750134ad623330149cfe84e78de1f3d2c8cc5ddb4dff134678772ebc46cebd3b",
    "75df6771284afefc4d908680f8e44b7aed94a6860fe2ef067673d94b962e40e2",
    "764ceed6913e4b715fc5928c0d5f63931b9f67416cdf3e4ac9e71daef38b1211",
    "774bd2e51c8018c58912cef484b7da76733105eec7c0737aea8d70c00c40693e",
    "7ba363fd2719a57df4786d90d0af538011b7cd47febbf70bafc2ad9ad20278f1",
    "7e600dd0a506787db6e6977daeb586ff32ba77342e4d449e28066a4634822916",
    "7fe42375642c241171618af326aff3d9a4cb675810ef81fc71d91f851b0c1228",
    "8a713e9168e52e7f1e5f641438b3049eb3ee51ea132822e8b0cbdb8ad12f364b",
    "8af61522820139ffd17067f1cd6cb24b7a405ac35e71203a9d1f4fd2070a3bb4",
    "91e3a084ed2c0abd89ef140dd088d1c17ad20ad628158eb6f08082563522fa63",
    "9870c3f45ba2fa2607d4eccd71d245ba91718efbd8da83d8f90e96d9aa71f26e",
    "a034332216188729ba0e2504dfac025901c2fbf64694e859bae6dc80369c97b6",
    "a2583e88333cbeca790ea73e78577a749e1500c9802d5f86798fb8308b69aa12",
    "a3cf2f91f751ea1889741adeef08ba0799c569e38291164cefe1cfa8b5b521ce",
    "a65912085837c4eed1e42044262c62607380fcfc376c9ff347a8fed885dd494d",
    "b17169eeddf50c33ff65ea351e7964db155c347294fba62ba1c72c0a16d8f18e",
    "b2dfc2c5e006ee69af1bd84bf70caa1aa0d21db3d0575b5e7146e672a318eedd",
    "bb073bfd31019a56a2b65be70a1501e2fdcb8639e34b6f488f57b6f8e40c258f",
    "c1db6403ede3f2cd7757e06eaf35b8eb536e9c7251f08d1b2a9fd34b8fea6916",
    "c2c16a9000305788a1afb443baa0db46f9d57f6d5058603ab5cf56ad381aaf60",
    "c6ce08b05a84eed4ca7074100268dd3c0b338a60aa47ab751927fc6ea028fb9d",
    "c9269f416355644a5284c133d4b8d902db30a3de0d0bed39e5d2849563a9b04d",
    "c99982fd0243d21419440e4a4047b89fcfcedc9f95584d0610190a00b92a1f24",
    "cd94d79864774407ef1234beb9ee84b191019b7b4bc855e40561ac16b1d8f22a",
    "d428969692e458b8fefb8b756296d4d4982179ed6aa29f87598425c782573d52",
    "debc41a706b42f7279f68ce13af4384620f7ca9d9f188616f808cf6fb6228c5c",
    "e1181b2662731a07f0aa1362c18d81c2ce7e16704fdb59805443919a18b57a45",
    "e183db9123211356f271dbeb85a1eb399208df515c3b3e03402cc4fce81e7f41",
    "e797f9b7b388cb897eca3c9778fb7596b78cacb1da6b8cf4b9fec6702781e553",
    "e87db25c9fbff737ff5a7dca789c9edf3623ee5a0c545854e0314f1712aaa6ad",
    "ea7129b0fe34be058c08a2e4476e44097acd111555413b939ca560eca9e54518",
    "ecbbf04253755f286a5aec7038ce6ac0661f94856079e2057a6c703b5dc1aba0",
    "ecc515945a9ed6b24fd43d5073a69d4d36a4b621b1097c37e00ff02868bb34ca",
    "feb15a245bb328ffca695908e4082ebe3517641460a4b45fa64608b9862cb1c1",
  ],
  // Runtime checks exact address shapes, reviewed targets and same-origin URLs.
  "universal/browser_navigate": [
    "601986783e9cb29b8d41d1090721fb89b3d7e9eb0e1ee30ba4605840f06052fa",
    "b0da90d656f309c1eecb63b41d6df605ac23a0ba6d756692b40296009b5068d8",
    "f94ddaeebe984dbd8710e8bee5ad9a712eb9b81ac050d12f0d671f952f29c4c8",
  ],
  // Runtime requires wait_ms, permits quiet_ms, and checks witness names and tab selection.
  "universal/browser_ready": [
    "0b368cc9fab6964b444c2a767ae5ef2fa33e7addcfd6e3dfd4e195e63c76b018",
    "11dcbb46e2e3359c419efc9e85182585a1a4045ea2f54a9d21a1204bbf077728",
    "2a9167e31dc2f4426bae8722631109ea8245e83946d0805c79948d6e82146807",
    "3dd0e8d433ca19becdf769512d980e2d8dd776fcd4c603b0f88379afd7c72aff",
    "8c610a4ec975554df509a62a5dd61681431cc5665b44252938ee6a18b191c6c2",
  ],
  // Runtime rejects zero pixels.
  "universal/browser_scroll": [
    "231b679eff7b6a435f8b1a065026698461e223de410ce2f51f23c42d3b906af8",
  ],
  // Runtime enforces kind-dependent fields, opaque refs and rectangle coordinate bounds.
  "universal/browser_capture": [
    "054f9f98ce6e137e193fbf27fd0de178a91d60bad4a78f26ee4a7044accfb57a",
    "13498dc939dfbe03dac358f52d3e6b6b8e0466ad6ee71e448688f93b96845466",
    "2aa95318e074cc1f4af8e8decefe3976c8eebd80467d2625bccea18481984187",
    "2d5f31c0ff1280004959fb7eac0118747a60df69beae1b51382af3e419f4d578",
    "38e5b03098e2028c48118fad99bcb70a125a312038266a3358ecbf44f0c918c2",
    "3d619a177a7f0bffb04c7fc1ac78d9236df2afedd30036a6c65d2ec709f24100",
    "5c73ad5d69ba55512d29689c200d886d8bd862443a89f22d0e7c629dedcb92af",
    "5dc7579cb2466e07633f71f5016682bc321ffce8fc1be0e670a01192819b723b",
    "648d460a47616c64b5612e6c4058d2aaa326e692e9d2a9137d0e13b0dc1b85a7",
    "72e3755988630c58f26cf9d1877278fc2f7d0147f2e3576163582f26121098a8",
    "82a96d6c0ee084357887350a6d46c8424a9e49855aaa1e87bbf731fab2bc2f6e",
    "a7eb4626e4d4f18f259fc0d3b9b77db6eef70bdbb1256934a2cd60f622a1de15",
    "aec5ff50290ef2e949dff4b6fb6e2d5875f0a3c62a5031cf0dcaf234eb3378a4",
    "d816569289cc1010b60abc74231bfcd86edfc1c60054c37e4c9eb46431431d28",
    "edea727c0ffc2497b000e81f26234bef276f7a50f417599b5dd870a8f0e3c12d",
  ],
  // Batch preflights the underlying operation and the optional expect target.
  "universal/browser_batch": [
    "0188e6f1fcf4d33cf67d7f109e4aba804f73af4983faf4af01828c6f1685e51e",
    "0296ff603145ce351294e6c5bad2960a5290adba8e5211ed17c4f5a5e2058bbd",
    "07c9f12c02543324e1c13c51a29e8b23108a6fc3eb3c47f3c7519670e98deff3",
    "0d72a96a00a44d98b861c5bb73c63f1b6b53c5e676e862ab52b6fa28fee9104d",
    "11f8b81508f15cd9824e771995586d915cbd342523d9ccf8c5a744f9ad054e77",
    "1502142be72b4d4e9d1b9c6dd345d01fabbb1c0bfbf615e2049f7e2741cc9457",
    "1542eeb0eb6faeda4de72886a02dce533570faf87f10df1eb5c4a047ccc9cc37",
    "18213c7300d2f03def5a0e09a7f077ac3d971baa7e065a21c5eab2be3116d383",
    "1aedb4d4b984ba3751911d44cd7ba100944fb0f2f65f218a8992692354d32065",
    "1bdce940208333f2ab834914321a43e994e6e6ba97c94f11159b25dd0a9cb6a8",
    "2176b021351f7006bc7cb395e898aa95a5aa5d494beffeae5b7fdeb0204e20cf",
    "21ccbffa71ce85999dd38ae5606807718a1c39507868099da87fb9b91801ba3d",
    "237f469a343b1283c6ea1a5b6af6a47d1b6eeb19e81a07ad000b20b987fccf2e",
    "238675c4c6d2ef072080e076e8f96e5dbae8bfc97a306b57d134edc899c23a22",
    "29b30a44463735621892f95aa7260a1118f3728859ac577558abffe04b8ccd4c",
    "2d4bc15a8cccfb3c7c7b92da6a4e5e3616d89e930684b96c237fb9462b38eed2",
    "2ec2c6a49e547517c41c2edcaa11fb92db4540c2ac8587fc20195dfb69a56594",
    "2f294e4b2240210af018904a502f96806514aaf719e1fa3ef0c288d23cbb1abd",
    "2f9aea6cc6bd27c403c95d30a7995c939137e41a1f549d8b27bf283e61a0fa5c",
    "30ef2f7f8f6379aa07f4a256d94f941af58a52c0e67b4ed882820780b5bf87d1",
    "34582cd6a4b611d40a3260e6619e3ff2aceec216f0e284aafdad971ad9566d80",
    "3796f717daa635e19de71fa9ba076da2a6afe6a43937b39930bf75b7cf0640f8",
    "40d959d25c278a81a3cbaaa2e018586c1684d525f5505cd6a4b29d9a7766b356",
    "41df4d47320b78b056822703400ca90ea13c04090d924e3065850551a980b977",
    "45d961e903195419f7d9a71dda351bb2984afc9f21d3122ca13dc5928636731d",
    "46fce783357c8b542694c8979df78482aca38cd2111cc6c959c072cf640144e7",
    "4975bd18f63ad0096eda9727107b6b5841a71ab30df1694955c0eeb1b5c4d93b",
    "4c4c9b5f80c44496593c32164b6dbea84d7fe2689517a37c0da01354d2bf0dea",
    "4e8fea349b0febd31e116b70089dde8ca95f66d0dfc3a50474b8d97a3ba6f073",
    "507f817ee9b82dcd442ab0f8419fbaf1c64dc6d0003f7755163871c6baab0048",
    "519078c62526bca52427f381dcc8dea9bbb202f0fc993c32dd905e196ebc0083",
    "53c9233ccbc89ddd447a298b615a35a1e5018de3486741fc7f629f0bdafddd41",
    "54d07759f17e64e87d7569725d8656a35363f6fd9b9ce816c76c76d881f72371",
    "552c1dd34d2d0776a4ccf7b814bc1b90dcaad7a8c3dd2c210a322a5d09b16660",
    "556f86e0da8347d14748406dcdefe6b0431456d069e1cac48b4e33bb22f491b6",
    "58d222f6a7acd36790318b6000be1eb13bf36e099c2bfa34ee636d85fb89a3ff",
    "59119b9a1cd32348615058855fc37797a7555854711ba2a9fe7f0ea7a39aac51",
    "5a42e7e3e236f1fb093a748bcfb57a50b1f517f78a64b31bb570a9bb86848494",
    "5c0a90021a58869420bf853cac3f2bb85fbfa86ebccc575d69f2eef0f86cdffa",
    "5c24b9a4f64b03abd8f3822763c08fc4cdc446febac25cf26c9c8a6b88626534",
    "5d713c636dba8d34a3204971f06efa1c4bced0f4bf9c760f8d7ed2387e44c9af",
    "5d98776be601f28fb2fa355629defc2f817ba099cd502acec4d2fb3c9479bafc",
    "60804192adf8a94a80491110d90865c9a291e0a4102eaf1073045514d53d2e3a",
    "6109cf4b945f5a2ef224577d091af997b684fc609a57b824540ea65b44876e7c",
    "63be90362760989b6a1be1d1b5e85dd77ed0b0da6af6a9476511778ba7dd4e8c",
    "6e32a8d60e26c1a904c32c57636cb3a533165f29da3a27d9860d64aaddf7d782",
    "6fa6d4fe58b7375f3169120474060835fdaea0a6ebb048adfcd4ca94dfb81607",
    "739d507a13b5d97f02473693f0d5b67d1bc5e5eab302bcf23f8262916fa03aa2",
    "76e93be630b7126cc18e93ae8ef77e53fadb495edb700f0731b9a357e8d97e06",
    "7d83bc9403479bc1e27a3912857040497c127622dee6c809a7341918b2107552",
    "7df5464c147b725d5a88ff14335a887001dd3ff24cc1f7ea066bb67b5ad43e6e",
    "808eeb6f0cd428259d2a1546d655cb96d35a38619ade69f51a40798d4be45953",
    "87c8ee7e361ceeeef6d26c7e8332459e042227a04b21854edf7a5e0362f2dc02",
    "884a89763f446f27f54ea0a6f7f3ae16cd0374f83a62b4e9fa79764e34a93029",
    "8a67de558bc26e9b1e89e6b36ebbeb771ba7d6f1150c996ab2e4b13165af504b",
    "91d6e13fd37ba4fa717bf8c0af1d9fc20b32a9e3ba8192cd78892d916c5ed7eb",
    "924586fc7538ab758582df98b1dd4a14a14522b1fc7f72fc45f9c69bd5f09047",
    "95fe52415b03b4b41c00047389053abb668d821de26a273cbd18d00cf226b3c8",
    "9782704e32e3b019f851d3495341a50a7739a381e750948feb7439d38b4b55ad",
    "97b4ff3cc512e6c9fc70c7c9e9182869c398a503fb8498fc65374fecfb70ab93",
    "97f382b04b6354e55e7ec98f8bfd441d1d473f43a5d269ef8e3ef1f6e45e5506",
    "9df690ec075f6001dab0eecf4e1087dc814a6dcda5e6aa0c45d5e8c19dac9d12",
    "9f14c24bb596f107358d078e92dfddb8b95695c3b16a00ed8ba5b405514c9768",
    "9f16c094aea77aebf39043803698db6e9ee4342d4d08cbd29ae1fa1ae523dfcd",
    "a182b37decf7bc35e14146d77c286498dbf275085e2d0c9953ea0d76d7ce6785",
    "a46dab281700a777226d432e07635460e59bac3de48185d1ad54e4dbcaf7b656",
    "a61083f4837ab7268c64e06a20b6611b4a32b5cfad62fbbbc94749631201e626",
    "a824cd3d1b3ec3523ec625c04d362747ea40ab18979f19bdce8748c812ac33c8",
    "a830116b0139dd3c5acb1df1374f55321fcc6afe263c178d0c782ae4d1b9d9fc",
    "a95fe3ba59dcd9140fc4eac0139818d6f4177f42bac128f294b3836fb10212cd",
    "aca75fb315e22fea0d0dcebdb49464aab1e4243d6a2ed1d85f147852ca5b93d1",
    "af735afbd7778980c9cfbddea147afd8fdff02ae0f3c05fd432ba9479de5ee45",
    "b291cf804a85d6f0e05ef56a4ed8d686608d42120b3ae9b4be014e921a46b9ee",
    "b544f401fb5aa493c1c86c1f7cb25a5213b270d8b30203c489597927aa6d712d",
    "b64e763ea277b496170594e42e6e4cb912229284234442b3f1decb93790b5272",
    "b878de1ddb181cff94e178d7a7dd29f3d403fd8583a4cb568f037b74ec49361a",
    "bc888a8e8ab8040ff787b5f8505618cab3d4dda74fadf241e0f29e5ba31dee8e",
    "be8ef4ec6990a946b0c83a2ccd4120e816819c865049e93666a92d8e57630108",
    "bea8b5943b13ae41a3974d8fa49b03cea5d5a6c0a59a1c5692f422ffedbe4e47",
    "bfc06fa26dbd4c7df1a2e41162bba57a8ef12bcb316ec5afb60e36c965cf82cc",
    "c2ecbf3dd04fb6d0a8d1d057fd7d4ddb602775c9eddbe200ed9943fd89017895",
    "c4edfa26b1c08917b430284c42bf6be9292810da04b35153c2d44742568c868b",
    "c7cf2af5ae48b76c60de1a14ea8009cd803fe04b17fd70b198b2276667945cd3",
    "c95dc52c52f36aba777a86db20cc829d43e3367b314b7d424a2bd789f7818ed2",
    "c9fa3835acf08dc6093e0b8f1489b88833aa2a6aaebfe3dd4052821049506ddf",
    "cba1dcdd46d2e3f39fe93f57d52cb8152940c48a52115536d0c0386ad15ee2c3",
    "cd67a4ce1e4cdfbf587d9af08ac82029f5d3ff6c4d0176aaf8c29e51a169c236",
    "ceb5f4d019f9e29af29b13b403c64d2eedbd8a247fd18b1c079e3c16fceac034",
    "cfe402b180dd4dbf2a674938b711a9c2f3f84eade0692b6adfefe5a40b1e82f3",
    "d0d48735d3b88ccd00c72c4eca0c9e738edb4ad375441ff4fe23388511bd1cdd",
    "d85acfeac8f4588a42d9b1c2467feac0375574bb89970824ffd9d99009897295",
    "e0f9421bdb7358ba90d065e0a9ee89777c28adb0553a04365658915f3cbef6f7",
    "e8ccd4e3349fa76e8cbe6cec07011e963a4cebe34bf889c7694e8c9289954a56",
    "e8f3b78b2df46cc10b0ec88a09bb291e05b6c44c608016cccfb6b94143a23127",
    "eafe5c62de18bc27ed73ef4789d576a0826926b03489a5c010c7b5ab42da80e5",
    "ec11719f0e932c4d5b7d4b0892d563b28f533d868ea1782feb3dbb3342230d31",
    "ec61b317eeb803c5f967a59087fee633a5c1c97f2e7506cb8fc4b9f5f4d747af",
    "edcc9f5bee63055e32f3d1278a4e3faf4202fef66a89a46095e78ee3ff1a5b9e",
    "edf6b0fefb600ee06267c8b71cb7f0bb853f61557cd4ef543da94d1c80d244a2",
    "eec3229e40887fc487c40adf2093e6904ebe294b621ed6c410a7a6b2c34d1d5b",
    "f059e96d9f00e2847dbfb4cba123ce5c560f345a9fe1b03647cc15304457f913",
    "fbc5030b690e810d59e105f033564aaaf6272ec80631ff0fc82319df89e7ccbe",
    "fde67879f377f4d9981d2c7805e1b6ae337dfcba91f76d53e83929eea6830fc4",
    "fdf156fbc1d1b74c2447023ca969de12d4e3ac3e0edb9886b291885c17f0f5be",
  ],
  // The real store validates UUID, MIME, control characters and canonical base64.
  "universal/file_put": [
    "02791cfa29e1b554b8a5c3ba8a2be3e3c240d72a0ea4d5bc30e879b7cb028291",
    "13325bff0ea667210bae08a832944d42e7e3d2b4ff9f7d9347dc32ea2ce59604",
    "1bf4ed9b285ec9ced4e37b937c077873b49af1bdb837211bb6b339438842cfe0",
    "209857ee534c4a75f3a92011cd4a1074ed560f9824d7f264d7b038b4950f1866",
    "375317bfe640fdc8b8cd95ef826d9252cfe8f05c3d0f0e96a265f49cdea3ec42",
    "5358df60a9963b7787bad03f2e9f15d479757428db5727e157a78ea0817e4118",
    "65ef126530d36b629e73936284efed5a9b15145cbc81a838f723b18537842fce",
  ],
  // Raw UI treats null as the no-argument sentinel and expects no empty object.
  "reviewed/browser_snapshot": [
    "58ca17bd8b05cb3432c9fbd798ee5652451da06a0d75d1d14116df010e301446",
    "7be769ad21c779b6711c0956e7abd14543a85d9bd063d5fc2ee384a4b9221035",
  ],
  // The reviewed validator requires since to be an opaque token.
  "reviewed/browser_observe": [
    "31326231e361f5a051fa62cb498110dad2955cafae01eb4a03b3429e73467fea",
    "a201d0ec0f299455ed98f5fda7fa4282fdd09935124ba8dbb48bf088fc113263",
  ],
  // The schema caps length while the validator requires an opaque token.
  "reviewed/browser_inspect_ref": [
    "a916030def59a3e6644e539200846fd02b6e5e06b7f5d54edfb1d1eabfa4944b",
    "bffa0b8b4786a331111924d81d25d2a1303313951b7fe10a9439c28ff84d2701",
  ],
  // Action-specific exact keys, required operands and token/text rules differ.
  "reviewed/browser_act_ref": [
    "0bd8f4d422c281dfe2237e3c0974cec1eadeb78f035205b246e41384426e233b",
    "0fc9b2e13cdda62bfcf147e5ccf7943255e4834ba183626fee43addff9be71de",
    "101ee27cc88f54e049c2d187d11365399041f8c61b716b2338eb84fea8d5fa6b",
    "121b9dc4ff01a2efede0be2ebcd49c3ebb6fc2b7be1ca62756600c20fc04b334",
    "1e426b9e1bdcbf6ceb6ed1b497714a45f3e74596afc4969a06a93a3a89f25754",
    "237bfac9b8151f7e6e13b65c2300e49c4d4acf8d1d885182835729ff127f3241",
    "2399da7f13851448cface745718a897186ffe54d80852b411b20b75af43d5617",
    "23b3cd9eb596addecd9bdcf34f5b7f4805d58786003a2982c476812501069e3d",
    "2945048f4e68ce2987371b17ba8284a6a38c3a6422b04f010c44ffba3e06adde",
    "2d65d450fd902bff29013840f3fc88e0a14dc2344ecfa554dc5c8e51de96d2a7",
    "2e733a69c87704354adf0b5671479aa72f07d4ba185fd2e2c7338110a1950924",
    "391853dd3af35d18326fa8a27f5371215301c07e688f8a2a586fef79bad7f805",
    "39ec7b8d5c3e664b905af55cd4499e49d35aabbc81d47693c5964b173aaa702a",
    "3d9e3ea7ea4ccf12a414017a2233f0aff06e88b6c1699e904a655857cb8ce977",
    "490c7a2e7c548fdcb6e7387d24c9c2ac12a659beb0c8366f912aeffd214239c5",
    "4c15d160e49eb9583e335df7dce7423c40e276742a42be50157dd6bc988e4dea",
    "4cb9bef95642d245419c5cb89d8ef0806756e99d177e2bdb82cd37d2e2070086",
    "5068914cf1f454300327a6e798fa4a73371f489381f2ac9d72329bc9944e105e",
    "51aa11a97208325e0c1558f47fdd0c5f29d8a897938a8c70abd36b0b55a17b03",
    "5b0885c74e062ce8a7c113a6972d7c2aef7fc25a5b313581d4b18f252c063952",
    "5d9d5d8632725b8babdef64b9f575b6ae1d514f23ce62fc5a0954d62937ba6b3",
    "603fc5ef16e2cc8a7f372b7c9daf3535bb0cbad89549da6655541589e102a6c4",
    "609267e684dd6141f6ccc22e46d7136b639025e78cacf96647767b2e9b3dcd6c",
    "6458ea918e4dd3886e679401545db6f8d25540f2841d4e4b76f8c99ee0fb3ace",
    "654a87e25d0c25259a96bc7b344dc90df00e3e60d55f518084f10f97f811cfd2",
    "69f9a88e59798131f77f1974d52934e2fc408df473c1d79c84e8386eae3abcd9",
    "6d11c43f322f8272afc0e56c23a281d5d54d2a0e47741f639b3add6c9a20814b",
    "715b8316d7d1002b3013313182a2dc7dd40e7469aeb127de05757682d6842e09",
    "717c47a35d241962265d8ec6d8c72282969a7872b30372b414c65b30baba681e",
    "750134ad623330149cfe84e78de1f3d2c8cc5ddb4dff134678772ebc46cebd3b",
    "75df6771284afefc4d908680f8e44b7aed94a6860fe2ef067673d94b962e40e2",
    "774bd2e51c8018c58912cef484b7da76733105eec7c0737aea8d70c00c40693e",
    "7ba2081384a0954954f4d658e760af861b6184683f105a98c519afcfde05ef0b",
    "7ba363fd2719a57df4786d90d0af538011b7cd47febbf70bafc2ad9ad20278f1",
    "7e600dd0a506787db6e6977daeb586ff32ba77342e4d449e28066a4634822916",
    "7fe42375642c241171618af326aff3d9a4cb675810ef81fc71d91f851b0c1228",
    "8a713e9168e52e7f1e5f641438b3049eb3ee51ea132822e8b0cbdb8ad12f364b",
    "8af61522820139ffd17067f1cd6cb24b7a405ac35e71203a9d1f4fd2070a3bb4",
    "a416ebcfc981585c4aff8db4078bc2968dffa19025d4c82d948731b404d67b0f",
    "a65912085837c4eed1e42044262c62607380fcfc376c9ff347a8fed885dd494d",
    "b17169eeddf50c33ff65ea351e7964db155c347294fba62ba1c72c0a16d8f18e",
    "b2dfc2c5e006ee69af1bd84bf70caa1aa0d21db3d0575b5e7146e672a318eedd",
    "b3baa1e761b7f0f3e0ea15a590e40730f7bda03b692072683605822738af8eac",
    "b76792488a8b8de4541ae8b1a44e1fc6e68966f98e240f7ea10a429233a2e7d4",
    "bb073bfd31019a56a2b65be70a1501e2fdcb8639e34b6f488f57b6f8e40c258f",
    "c0036c39bdcd306f2a6f0564475400fec203df798dffe0bcd91ea12344bac357",
    "c2c16a9000305788a1afb443baa0db46f9d57f6d5058603ab5cf56ad381aaf60",
    "c3dd97b36630ded1104fad3a3cb04127812b7ca9af22ffbe7ce30cfd7022da2e",
    "c6ce08b05a84eed4ca7074100268dd3c0b338a60aa47ab751927fc6ea028fb9d",
    "c99982fd0243d21419440e4a4047b89fcfcedc9f95584d0610190a00b92a1f24",
    "cb3dc693b420aed852722ccb8e5710c28547e49acf5a41489bdababe2d871db4",
    "cd94d79864774407ef1234beb9ee84b191019b7b4bc855e40561ac16b1d8f22a",
    "d10ba8217e2c32e139114822bac959cb68a9059ad342c5f766ec635d9e1a164b",
    "d428969692e458b8fefb8b756296d4d4982179ed6aa29f87598425c782573d52",
    "debc41a706b42f7279f68ce13af4384620f7ca9d9f188616f808cf6fb6228c5c",
    "e1181b2662731a07f0aa1362c18d81c2ce7e16704fdb59805443919a18b57a45",
    "e183db9123211356f271dbeb85a1eb399208df515c3b3e03402cc4fce81e7f41",
    "e53fc4842d7138d774ace6e5402454775ebcf6dfec441c9cef092f6137ac3f48",
    "e797f9b7b388cb897eca3c9778fb7596b78cacb1da6b8cf4b9fec6702781e553",
    "e87db25c9fbff737ff5a7dca789c9edf3623ee5a0c545854e0314f1712aaa6ad",
    "ea7129b0fe34be058c08a2e4476e44097acd111555413b939ca560eca9e54518",
    "feb15a245bb328ffca695908e4082ebe3517641460a4b45fa64608b9862cb1c1",
  ],
  // Runtime checks exact address shapes, reviewed targets and same-origin URLs.
  "reviewed/browser_navigate": [
    "0351438cbdba3a653644782fb66b33e5496c3d5838c8dd928f3875e0000e5d7e",
    "07a9eec183cc72f6bdbcfc5257488e029cb55898baedf79969a8623436f236dc",
    "0ae0343f1688e24a21bb137f8993fbee98b6b97f49d18d1356194ab08b3d9218",
    "0d116e92c28f479f737fb93d17cfb4c3c4127c22dac9b31b2b65cbcacbb2c649",
    "0d619b6b7672c908686dd1c77f26ef2350f3a02822ac7e174204136be4752082",
    "16bb13179fea5b4dc764e082f79dfc26a25d69e3effa941f522f33849ff2dce5",
    "271851f9ee3324ac075c7053d3bd2ac7032f37d139c2cc522c1c002153b0a502",
    "2729d4cd613ede93a360fd3b9cd262b919cf7b1fecb1813326749c748dc7cb77",
    "375dfa3cf38ed2bf65adee1bd31c657899e12b1e98f4e3190a792626b851ec1d",
    "48b3576ac8524e6f523d6154f517d49e64139d4b26b93c4c64ae4102d8c9c668",
    "4bd6b7509d2c597d55b0c3b2f7159a5522c176e33b0d07dd55b0e0e83a7596b9",
    "62ae69834847e2c6032c27a39b3b87e81e075b39040ad46392218c2c2d3820d9",
    "6d62b3c6203d7b7e2472e03d2f6f0e2fc1d8245cb1a54dc7580797d096db791a",
    "81a9d95acc7fba660184862c62d2316d92a574276df7088d6207f4500d121bdb",
    "92ca717affb9638baf097c8347594fc78afd294dc1140c610e58c57089da5405",
    "a92bd6e584f34e49de8451347591de4dbff0615bb4040a26c2d9c10fb6be70a7",
    "aea89a1f7ba3ca37b2eb8449761f827b4afa6acb17f8af81e2a283954ba8d42e",
    "cd21bf7e4a1bafcd01d8ab5c87e28b4769949b5677116e1334c6f6a842e778d2",
    "db3a1fd8f7bebd2cdfcfd1353889eab9bc1ebf1120fa394d45953823f4a3de64",
    "e5e8853a6ca15a6dc7741b5d477cbce99a261bd384f48c3595c22cda5411ef19",
    "f94ddaeebe984dbd8710e8bee5ad9a712eb9b81ac050d12f0d671f952f29c4c8",
  ],
  // Runtime requires wait_ms, permits quiet_ms, and checks witness names and tab selection.
  "reviewed/browser_ready": [
    "11dcbb46e2e3359c419efc9e85182585a1a4045ea2f54a9d21a1204bbf077728",
    "1bf5af20e4a736fbc477e28e214e283a938e211db6697c77450c3835102e6ef5",
    "2a9167e31dc2f4426bae8722631109ea8245e83946d0805c79948d6e82146807",
    "3dd0e8d433ca19becdf769512d980e2d8dd776fcd4c603b0f88379afd7c72aff",
    "5796363ecc578886e6ebd2e864becd85ed1dae7e0b0ccc3e7bc97e95e60a0d81",
    "5b5984bff4fe6c9dac409974a89147e12471356c9450e156a4dbd3e9d3468eb8",
    "67708ab18609fc67da2440059600a2c0345379a0e717eb7f91b2a7557dea896f",
    "67ba6739993256b29aa0341d758b430bb669ff91c7117a4802a78ff58863de12",
    "770a7231b758483ee78b200d3f0a534c96407998ad8289c8d5c5827ba19ec08d",
    "85663dea856007774a52a773335c034e4f2a3bbc4673475be5093122309591e9",
    "8c610a4ec975554df509a62a5dd61681431cc5665b44252938ee6a18b191c6c2",
    "a7c63c0625afb5ef27e8e63e35475d7e61666c410be7e22b661ea04a3b06d0a4",
    "b62baab7555643d150a7b5bfdc86a983bacd7e87a8acbc8e81e67ec931c3f623",
    "cbd943a8aa7cd88649ce348a20848c917b6ade3b783097788e5dcf7a01057ec0",
    "d29b6fd3229ee422eb57465091690e497c711b7a6816a64bcb20d8c7fe8fe8df",
    "dfd73b3a17b7c99db16384cc42e33f4b06f64cb37f3897841f81949e31d4ed96",
    "fa06085ec8ed3e508d310f51a1b0e3e1723655b39da804b546019b53dab24b7c",
  ],
  // Runtime rejects zero pixels.
  "reviewed/browser_scroll": [
    "231b679eff7b6a435f8b1a065026698461e223de410ce2f51f23c42d3b906af8",
  ],
  // Runtime enforces kind-dependent fields, opaque refs and rectangle coordinate bounds.
  "reviewed/browser_capture": [
    "054f9f98ce6e137e193fbf27fd0de178a91d60bad4a78f26ee4a7044accfb57a",
    "13498dc939dfbe03dac358f52d3e6b6b8e0466ad6ee71e448688f93b96845466",
    "2aa95318e074cc1f4af8e8decefe3976c8eebd80467d2625bccea18481984187",
    "2d5f31c0ff1280004959fb7eac0118747a60df69beae1b51382af3e419f4d578",
    "38e5b03098e2028c48118fad99bcb70a125a312038266a3358ecbf44f0c918c2",
    "3d619a177a7f0bffb04c7fc1ac78d9236df2afedd30036a6c65d2ec709f24100",
    "5c73ad5d69ba55512d29689c200d886d8bd862443a89f22d0e7c629dedcb92af",
    "5dc7579cb2466e07633f71f5016682bc321ffce8fc1be0e670a01192819b723b",
    "648d460a47616c64b5612e6c4058d2aaa326e692e9d2a9137d0e13b0dc1b85a7",
    "72e3755988630c58f26cf9d1877278fc2f7d0147f2e3576163582f26121098a8",
    "82a96d6c0ee084357887350a6d46c8424a9e49855aaa1e87bbf731fab2bc2f6e",
    "a37377c3a02dcf40f06e6f9453601b15535e904d0b6a1f96216118c1571f6ce6",
    "a7eb4626e4d4f18f259fc0d3b9b77db6eef70bdbb1256934a2cd60f622a1de15",
    "aec5ff50290ef2e949dff4b6fb6e2d5875f0a3c62a5031cf0dcaf234eb3378a4",
    "bb4500a0aa6238b7a5b8efe03b1ae83f51fc212390293fd70a9580aed137943c",
    "d816569289cc1010b60abc74231bfcd86edfc1c60054c37e4c9eb46431431d28",
    "d88f92e947f3259f03e3955778e8736447dc06a070d52be90951eda683366324",
    "dd3577f050dadc1b0e680eed5d95e755b9698be0fb815eeeae6d38c8e8bd82dd",
    "edea727c0ffc2497b000e81f26234bef276f7a50f417599b5dd870a8f0e3c12d",
  ],
  // Batch preflights the underlying operation and the optional expect target.
  "reviewed/browser_batch": [
    "0188e6f1fcf4d33cf67d7f109e4aba804f73af4983faf4af01828c6f1685e51e",
    "03f2fa18589990ab8a4dc09fba83d60e787b501085ad33e0b3d301aa5dab0dc9",
    "04d2cb420fd428879c1797726c47112a523e5913a89f630fb5c93fbb4b0e3171",
    "074fffe1fca831356d09e85c6e1d1ffd8a9f96e55e23bb38b8b1e9cf671c34a4",
    "07c9f12c02543324e1c13c51a29e8b23108a6fc3eb3c47f3c7519670e98deff3",
    "0a24037f04b5a1fbfad9ff4ae5df083782b917ecd621a132993f4a7597480f8c",
    "0ab01bef662ba318ff788e3eb89d087bd07b89834ea49c143d2f5cfdb6340f14",
    "0bd89807fff3af2656e385ed56ccea63a3a26b9695c74479bf689b9881af50ae",
    "0cb574fb38acefd92878e5d6d9e573b7fda13e5198eabe2905a104cec0bbce09",
    "0d2cc6a953c3afc32e1ec6047658f2fba331dffd901e4ba6923b87f55203c760",
    "0d72a96a00a44d98b861c5bb73c63f1b6b53c5e676e862ab52b6fa28fee9104d",
    "0e287b6634a2053d4c7a4ded1021b33a46a4f756eb4bb8df27fee0b4f259f250",
    "110f47ae13afc2ac3c4a8c64242192aaf650069354609a46af06715fabe2fa5d",
    "11f8b81508f15cd9824e771995586d915cbd342523d9ccf8c5a744f9ad054e77",
    "1256ee779bc9a041981a409f1e101cc46b272c04914e17f782aa04f653842b44",
    "1313e7cda7af4d52318fcf83e2649fd67f108ae84f6364f093e7172227866b9c",
    "1542eeb0eb6faeda4de72886a02dce533570faf87f10df1eb5c4a047ccc9cc37",
    "15a6c7b98fdd74b96d48a60914e1b6744d8e75ea11748c41d72644d8eee81e3c",
    "15f5575bcd0beebb7f03221060a0368202afe330b384138b5d1b69ac26d9521f",
    "18213c7300d2f03def5a0e09a7f077ac3d971baa7e065a21c5eab2be3116d383",
    "18f7dc7b14782a900019dd52019a33a6592d8db7f8c6e960715b6ba282581d2e",
    "19f0e6d7cd93cc7719669dc25f68c2b9f296ee0158a7f3e78f3246ecda9f1750",
    "1bd6e0ceaca728f19ee1ef93abcafe74225d205f83b2b376f2682f3279f91b95",
    "1df251f455337f346c91212c3d2e12ebd301257d969ae7a326f2a4ea72e71a9d",
    "21039f350047f1c0347b61589c5de68517367bb0caa4161cad6993a3d91a735b",
    "2176b021351f7006bc7cb395e898aa95a5aa5d494beffeae5b7fdeb0204e20cf",
    "237f469a343b1283c6ea1a5b6af6a47d1b6eeb19e81a07ad000b20b987fccf2e",
    "238038ffd58d32d21495bc3162893961ef68a6aa0c2c68f86bff86716029f6fa",
    "23ea5cb0c0213639fbaf4832dbb9ead3d04ee3270534a81cebf3a7108ab6bfd1",
    "27368af02ffadebc0430475d1cd649c1f4d331022d69d24aa9918451c7368734",
    "283d8a79c4409a5f83e870ec0e6a53331e1e23268c11ba123e0476d0167fec13",
    "289b78fbe349a654b25dd8b38b8625acbaa5a6a3b5c4bf72835dc7dd2810899a",
    "2bbe5682d207e16523ae0471eb8d536139e29681a1d5c036c320a36d6bb61569",
    "2c2df2a2c5544b897b225627e759369ea7255e69108cbd8eb3fb180fe86f7a0e",
    "2c658f5785263e49ccfe1412657fc68d66b502de26e6244763d138f812edadf9",
    "2ec2c6a49e547517c41c2edcaa11fb92db4540c2ac8587fc20195dfb69a56594",
    "2f294e4b2240210af018904a502f96806514aaf719e1fa3ef0c288d23cbb1abd",
    "2f32fa2fe98fa3178734b74e9cbab72ced421f70ea017b01aaebff7ade209aef",
    "2f9aea6cc6bd27c403c95d30a7995c939137e41a1f549d8b27bf283e61a0fa5c",
    "30dc3a5aa2143e1cdbb60df82520b7b8aaf8135fe10cc597303b21f5b34b75e6",
    "30ef2f7f8f6379aa07f4a256d94f941af58a52c0e67b4ed882820780b5bf87d1",
    "335b390f61f5a239dc9a0df325930bddfad46bc1c84cfff58a219443aa0d5c76",
    "34582cd6a4b611d40a3260e6619e3ff2aceec216f0e284aafdad971ad9566d80",
    "3616bdbe0cceb4c56be912cc5cbf3a42c50f1e4ecadffff13063bc075a780de5",
    "3796f717daa635e19de71fa9ba076da2a6afe6a43937b39930bf75b7cf0640f8",
    "3883802aa961f0fe1f543e6bb0a41b9f3d0c4182181579dcbd29bb24285c5417",
    "3d192ba00c1690f74f1a3566eea9ee609c48533851ca9220bf40a404b5434744",
    "3f7c018066274b52b15512ca0a9e898e6277dbc544d206601733833b5d1e7d05",
    "40e43d7f3138f19c36df2de144cf8c5f58ad69460e1da0c1c24ca1b21cedb0f0",
    "41df4d47320b78b056822703400ca90ea13c04090d924e3065850551a980b977",
    "44ce85604ee185e2a4f8f22ce073dee321a472f8434abf01a7189c179f28b81a",
    "45d961e903195419f7d9a71dda351bb2984afc9f21d3122ca13dc5928636731d",
    "46cc16f52525864abbcb9f7a4a52b3dfc0c91d5f83e162f7776a1ed363c700ad",
    "46fce783357c8b542694c8979df78482aca38cd2111cc6c959c072cf640144e7",
    "4975bd18f63ad0096eda9727107b6b5841a71ab30df1694955c0eeb1b5c4d93b",
    "4aa0e80061d17407630fb0c1cfff5873ed68c55125b805df44a290fce8428062",
    "4cd30df1119f4d84bc28dfdeca88243e6af218fd9b85739de6788dfa46fa61fa",
    "4d76e107a8b49463ca4e92242216665ed518ee7868f5975b4d41363e78702c79",
    "5041f2885644895b8bdb2584eda6200da897dd84ec95aa7d617a36623edc166c",
    "507f817ee9b82dcd442ab0f8419fbaf1c64dc6d0003f7755163871c6baab0048",
    "519078c62526bca52427f381dcc8dea9bbb202f0fc993c32dd905e196ebc0083",
    "524269826fc4c1cbd2f1ef6c21b379b4cdf5f7d5eca8f5d08233e3df0e9df1ac",
    "53c9233ccbc89ddd447a298b615a35a1e5018de3486741fc7f629f0bdafddd41",
    "53dc427bc70e5436984148282909530f126f6c06683b6265519b57d7da663677",
    "54d07759f17e64e87d7569725d8656a35363f6fd9b9ce816c76c76d881f72371",
    "54fd105903a61b66847ab5b45f22dcf5405b24cc70d571a7396b29392d15e27d",
    "552c1dd34d2d0776a4ccf7b814bc1b90dcaad7a8c3dd2c210a322a5d09b16660",
    "556f86e0da8347d14748406dcdefe6b0431456d069e1cac48b4e33bb22f491b6",
    "58d222f6a7acd36790318b6000be1eb13bf36e099c2bfa34ee636d85fb89a3ff",
    "5915b8bf953a87f34bc9c516a37fa5ad17fdc3556415fc1a102ec1b46794ea2a",
    "591691768ffa59c2f22552b9438fd98a85432448da67961289d9de6195544c5d",
    "594a92b0771d67e38521628ce137092dd112b54bdcf3c0f0cdfcc265ff699662",
    "5a42e7e3e236f1fb093a748bcfb57a50b1f517f78a64b31bb570a9bb86848494",
    "5c0a90021a58869420bf853cac3f2bb85fbfa86ebccc575d69f2eef0f86cdffa",
    "5c24b9a4f64b03abd8f3822763c08fc4cdc446febac25cf26c9c8a6b88626534",
    "5d713c636dba8d34a3204971f06efa1c4bced0f4bf9c760f8d7ed2387e44c9af",
    "5e423dc065ed011384ad82516cb496212f000258f1f630b426304c4cc8a57b87",
    "5f51e2b0739d916411f6cde04e7e0c47d1a40afacd2611046825b7c9f9844907",
    "60804192adf8a94a80491110d90865c9a291e0a4102eaf1073045514d53d2e3a",
    "6109cf4b945f5a2ef224577d091af997b684fc609a57b824540ea65b44876e7c",
    "639dae70a9126865d0f2b60866b41859461734eb35683c6c9a186fc7261ebc9d",
    "63be90362760989b6a1be1d1b5e85dd77ed0b0da6af6a9476511778ba7dd4e8c",
    "65445b1ccbe5e3513ccf3265acf8239e56ca0743dc6c8cfe60e810b458708e3a",
    "69ca6ef90acf6acc34017ff18e2bbda1388e073a26250c6827bc7ba0481327c9",
    "6acf0344eebaf4f8b4646459598a4d7d117ee845b2080a4505e70252977f1d77",
    "6c480ea1d81aa6ad4a8aac3601d98eefb7c2322646beca8ebcbcfd90d9e0bbeb",
    "6c8a796a30376d49cb5562ed8cb1dcdd68261b3ec676e8c9da975ae370793a40",
    "6cf7d28ca54b67e4d5e0f4f590fe06f900d34083abb639408e5afd66feac6216",
    "6ed2a6959309f8b81622e975fcde5e9c9915cdf19b361eb4950a94fdcc3a20b5",
    "6ef7e9ed4ebba8e5ffc6784260f15b352adf68bf3c29ab0994c6c0a08e0934a4",
    "6f6d20b5e7358d9fadbbe15daf12ed008ca6959d848fcc67453d968340b3a623",
    "6fa6d4fe58b7375f3169120474060835fdaea0a6ebb048adfcd4ca94dfb81607",
    "6fb380ab5f5faaf6d65c7fd5fb0aff9933b8deb70737eff02fe7406c4f146177",
    "716c15a2ab696fbd13bd43b8d1d592a2e0732f608b3e3aee563c36fa2f19b89e",
    "72a65eb43cc77d0112cd618ac95b69ccc8088c7db8d80cc194d60c513f3713ca",
    "739d507a13b5d97f02473693f0d5b67d1bc5e5eab302bcf23f8262916fa03aa2",
    "75691db3a16137d6eb947c490d5ef7c495f9914b603f6f3b4665dd70a1bf37cf",
    "76e93be630b7126cc18e93ae8ef77e53fadb495edb700f0731b9a357e8d97e06",
    "782c746ed4887884712bdf2e2daecf2bea0e1ef797e485a98de3a193859a439a",
    "78cb8603bdadb47111f41821a8e0651484488e0d031d2b0c00570f7cf3f44704",
    "7cdc58ecbb413f3665b38fea0b0d7a15c0a626988ac1afd936c0b94afe9da823",
    "7d83bc9403479bc1e27a3912857040497c127622dee6c809a7341918b2107552",
    "7e6e4e32ca5249d4b0e422579cd64067641342b9340dfe39381e2814d54deb2d",
    "7fcbf4b470bf91ca7c8ac267d1d22d358169708f755bc33619c4c629f7f7b07c",
    "806f0cd394d258a7af473b40bc3dfdb6285861b0d7c1c36d6124d6f639abb1b7",
    "808eeb6f0cd428259d2a1546d655cb96d35a38619ade69f51a40798d4be45953",
    "8495666517f30a5433737fad7f1ebb0e0570b2866e0cfb673a8f5311ac0b1470",
    "84fa5f2c43cdbd9f5c6ee892657de2e720e1826ece56d924b30caa874a44bdcb",
    "878f530d3676abe6112360ada663e4ab8934a47406420052fe660cef69e500cb",
    "87f898d93fcd67dd305a98748d2e115ae9453bfd463c509be49f6f895a2321e1",
    "884a89763f446f27f54ea0a6f7f3ae16cd0374f83a62b4e9fa79764e34a93029",
    "8930b94b96fd42822b8a3b5d59e94d03b7dc9954d5335178462a0d9748fc3a87",
    "8a267f2528ceb9b20c963fd37c6de1bc3f854c2c87503e5b91ea7c86af3b70ac",
    "8a67de558bc26e9b1e89e6b36ebbeb771ba7d6f1150c996ab2e4b13165af504b",
    "8a67fca189cb607104ed4cf986393c2e46616c31beab9167abc574415d474662",
    "8b4872cabf1f2899b87a7fce84eab4980c0792e95695beffe05b9db444fd694c",
    "8b8a93134685f81341fa7fe04f3f2acbccfb5b596984ccd0fef33c8e48d497e6",
    "8de4b7cab652478a638959d614184f1e686d3fd92f95d21bfec708b851daac9f",
    "8e729bacdb4e7864f2ab4e4081059beb08c75bafab69507f75f426b37f12a3f3",
    "924586fc7538ab758582df98b1dd4a14a14522b1fc7f72fc45f9c69bd5f09047",
    "94dbf8df3054b8a9cce303627b5f708bf6838307235e87f57fe709a5c104df60",
    "95fe52415b03b4b41c00047389053abb668d821de26a273cbd18d00cf226b3c8",
    "964af7d7aed90778147a3ed2cbd4be1b8c3e85038866cf78ed69000b7b07c906",
    "9782704e32e3b019f851d3495341a50a7739a381e750948feb7439d38b4b55ad",
    "97b4ff3cc512e6c9fc70c7c9e9182869c398a503fb8498fc65374fecfb70ab93",
    "97d0efd8431b943bd0a6891866d1e702bcbd6d6555fb83fd433020a88bfec4d0",
    "9893a1af3c681b6c1652e5bbfcc1821f0721bec71677fccc0616aad10fbe20b4",
    "9ab914e93e86c058c52f05b5bcebc6405580eb901dbdf5611af69bdcc29b2a35",
    "9c9041364c3f33ddc1c9f58b0025e3b3b8a9eec55243475ece07625eddabaad4",
    "9cd6c47551bf767e68febc104f0b9c9d39892aa99f49c54c840034e8dc4f3a1c",
    "9df690ec075f6001dab0eecf4e1087dc814a6dcda5e6aa0c45d5e8c19dac9d12",
    "9e157b2b625ab47e191d3f99129b0cbb12f800cc3f2f991d2fdad468db953f78",
    "9e9f2b30e49bdd3afc47fba06c3a7e367e3da3a2c90ca00d9b2de00f4072b400",
    "9f14c24bb596f107358d078e92dfddb8b95695c3b16a00ed8ba5b405514c9768",
    "a05f145591b31ae68aa7feabe34ca614aea3d8fc36b87b6ee436d62ef0dd4e4d",
    "a2337011582402cb4c1cb2a00b19086f7fdba1d45f37ea03f37d28fecae7b881",
    "a25e769cee419d9f158c4d2bb0dd3bd89b252aee95c4482875f122df67596216",
    "a3db96699d3cc5b8527520e74aff886a96dabe608c12480837a086776f2ee11f",
    "a5b70edd23691fc343c0602da08d8eec44f60ff413406ba7b0200dec4f7bf1d5",
    "a632b28d627190a5db241e961eed889442c72429b9a3db77f04386a856ee8d87",
    "a6b7d43b0e41644738c4ba70742a1be013403da90c54a0888583857df7888353",
    "a7bb2922722ebba2efbe49ae91d0c8fa5f7031ad50d974f408cbd9fe865accdb",
    "a824cd3d1b3ec3523ec625c04d362747ea40ab18979f19bdce8748c812ac33c8",
    "a91b088823224b79bcc467eabffb4f626af326fbf149d433622a256d0e7e2d1d",
    "a95fe3ba59dcd9140fc4eac0139818d6f4177f42bac128f294b3836fb10212cd",
    "aad58420efb31d1c5a2965189f093231a513a3bd30e9d30d1f8e46c3c8822b72",
    "ac0d5d75fd19d5c002f8d60da5b4091d6847f7f818ddb15d9837d48507569b45",
    "ac3fd48867e2086a013b3b51d3f48d4308ac90cdeef81494f0041ce4f6f51a45",
    "af179b1f838136460782880e3e056a085e3a467d764bb96b581ceeb96fa7adf9",
    "b11bae5a0928fdaab394c97ed8d0e5adf885034936581a8424a4b35603aab5e5",
    "b222e816ff6bc4fc8d48a97dd919ee55299ea8354a7cb3a2f05b890d91699901",
    "b2f6110e2fefe492321c7051e4a15a9966a6d8bd720c81453e427db0f7a1d050",
    "b544f401fb5aa493c1c86c1f7cb25a5213b270d8b30203c489597927aa6d712d",
    "b724d600501ff0ea91b6a04ae5fd33a80de06097e8acef32056254b7270a1bb4",
    "b75f25642ac1878f6b8ee49ef62d4e2f9b62b78ba04b61325e67ec99aa77c851",
    "b8c88156da768633f97b29c24461bb5fc4b21aa12aeb3efdc7bf7f1f799b6dd5",
    "bae40fc81e9e079cd5b45d066812b590a706bb689ced382fb37162d43ce0753a",
    "bb0af0c09ef76e93bbf4df74e28acb26ce2361587c177725d2ba1f8212a36220",
    "bb79858a780d9c064c198e6ca4b433a034588598f5aa03994bc2f6174cc4fbb4",
    "bc888a8e8ab8040ff787b5f8505618cab3d4dda74fadf241e0f29e5ba31dee8e",
    "be24317b1a6c85c2d4da9ce31b82b5fb7993d77c0b88dba96a99a7181d7726f6",
    "be8ef4ec6990a946b0c83a2ccd4120e816819c865049e93666a92d8e57630108",
    "bea8b5943b13ae41a3974d8fa49b03cea5d5a6c0a59a1c5692f422ffedbe4e47",
    "bed18dfd444d30757364b1b9a41f19c390fc134b6c5f7285a36a33e3a396232b",
    "beda03b63e40b18a349117f7ed1b4eb02ad5a78b1cc75ea62618261e9cd35781",
    "bf1135c51b383e7c3ec60585d80b2db31f17b82e7f70be09e610cab9d6df927b",
    "bfc06fa26dbd4c7df1a2e41162bba57a8ef12bcb316ec5afb60e36c965cf82cc",
    "c00e2c1d8bfb48df315f9955bf7777dccbe2db6d7db95facd211371898f02848",
    "c2ecbf3dd04fb6d0a8d1d057fd7d4ddb602775c9eddbe200ed9943fd89017895",
    "c47a6508b08380890b577ce17f0b1247c4f387730ca9808cbdbb91bb33e50bc4",
    "c5043ecec360ca0328c9ffdff84a26446a2ae1ab9637e8ba1526e61490a2fd02",
    "c5eaee789a26a3b5353e9521e9bef8497c9d8d08a88b9e7c1a1b5b7d325c35cd",
    "c7cf2af5ae48b76c60de1a14ea8009cd803fe04b17fd70b198b2276667945cd3",
    "c9fa3835acf08dc6093e0b8f1489b88833aa2a6aaebfe3dd4052821049506ddf",
    "cbd14fae3dfd71a079d162fbc685d6f24b9098e4666881efbbac1f8091b85c4f",
    "cc1d27160837cd377759489681ed258e1992066aad0a7fbfe7659fc49813434e",
    "cd67a4ce1e4cdfbf587d9af08ac82029f5d3ff6c4d0176aaf8c29e51a169c236",
    "ce459b16572c6144bc9c6cfd3837d19318a655811b3d8a270686b4bc3828d4a8",
    "ceb5f4d019f9e29af29b13b403c64d2eedbd8a247fd18b1c079e3c16fceac034",
    "d0d48735d3b88ccd00c72c4eca0c9e738edb4ad375441ff4fe23388511bd1cdd",
    "d1bc19a5d4e1989c909ccfdbd24710218b1614a3b0d8fc5257f942c0701739dd",
    "d2817852b19037d3572498f362c958580a62bbe8bed59a0c2d4ea94cc5216ab0",
    "d35e73330d2fe7bd9ac10c4376b36865396cdfd146d0b765475fee60b05cbf62",
    "d4622796861cbbb04b9e0fc93e02762714c81631aec3d5ea7701ba03d239745c",
    "d5b1107973ef4da2678d54d9e57d74956e7ab1db3493e0f591563c7b60de06a3",
    "d5f398dd7501ff8e0e5f807028a4d5624e26dcb97afc582a696c4adb2ad1a396",
    "d85acfeac8f4588a42d9b1c2467feac0375574bb89970824ffd9d99009897295",
    "d97108d35e73d2fff2962d0890dd6f92d20a9e6f1397d9c9e4476ebd3f4e041c",
    "da9c4dd85f35984d7525a00a51435b8d69a4ef9ba9fde73468bdb2c6d91c9519",
    "de2c5d0cd3403e95c725be1ab9b05f6cabd0c521d8b38552dc2af0113c96861c",
    "e04bb3e88018e437fe0ff44e929817b7ca32c39950657387653c7cb792a58747",
    "e0f9421bdb7358ba90d065e0a9ee89777c28adb0553a04365658915f3cbef6f7",
    "e2759718dcf27f5922f7434fb88a2c792e225a2b46cb58f72cc9dfe9dee343b6",
    "e2d2443014628f3ace8f5ce2303bc99176325747d0cab8cda4df6df4a809ae80",
    "e2e0d43017b1b8b4c3816d7e7bfc11fee40b2ae551856192a583829a306e2055",
    "e8f3b78b2df46cc10b0ec88a09bb291e05b6c44c608016cccfb6b94143a23127",
    "eaf1342868223508aae6a2ffb173d1426f14c763dacd86d90b3c452550d37067",
    "eafe5c62de18bc27ed73ef4789d576a0826926b03489a5c010c7b5ab42da80e5",
    "eb7c4c58b9c2843a555ff0af0c9c9bc1bde6902e826fb543241cba96fed65eab",
    "eb9f77a3fde1a6d805892787d64c3ab2067d7a19f74d77a3e71e580a520b79fd",
    "ebcf1b941e82303fb621914625fdfa27d591f55dd636334eb342384233f23684",
    "ec11719f0e932c4d5b7d4b0892d563b28f533d868ea1782feb3dbb3342230d31",
    "ec61b317eeb803c5f967a59087fee633a5c1c97f2e7506cb8fc4b9f5f4d747af",
    "edf6b0fefb600ee06267c8b71cb7f0bb853f61557cd4ef543da94d1c80d244a2",
    "f059e96d9f00e2847dbfb4cba123ce5c560f345a9fe1b03647cc15304457f913",
    "f323542d3934c8a14ea6071110dd4d3088827002aca1c096c1861ebb7dfb9b6a",
    "f6c8340f6991e6dfea53e155699fd8a047986271f58ddd090bf3ccbbf1dcd229",
    "f7160e38da8480ad055f73bf58e593fc4e8e180595b2ae8f224884a582b197ac",
    "f963c1ff6cd9cc6e71fbbe9604469c4b10bcede6b062f52fe07de9e23eaea55d",
    "fbca3860496ffcadd18b7b4bbe6f55d28529f22361727bb55d175c6ff76feaf0",
    "fc207be88ccf9a16165a3188985b9381767cfb18701568101761bf9f33a7bb6f",
    "fca6ef0ac3def0793dd061be1b241b013f0f29c883d0955d174af836b7670673",
    "fde67879f377f4d9981d2c7805e1b6ae337dfcba91f76d53e83929eea6830fc4",
    "fdf156fbc1d1b74c2447023ca969de12d4e3ac3e0edb9886b291885c17f0f5be",
    "fe0b633bc7016b32d8d1a13d1b39577a6e46ececb43424d2dbc00914955d862e",
    "ffccb180ae7cfad001cf0733449ed973576e317e0a4e8a1a9b51578befd5d2b1",
  ],
});

test("browser input schema and navigation validator match the measured differential", async t => {
  const directory = await mkdtemp(join(tmpdir(), "isoc-contract-"));
  const artifacts = createSessionArtifacts({origin, verify: async () => ({authenticated: true}), spool: {directory}});
  t.after(async () => {
    artifacts.close();
    await rm(directory, {recursive: true, force: true});
  });
  const ajv = new AjvJsonSchemaValidator();
  const mismatches = {};
  const counts = {};
  const shared = new Set(browserTools.map(tool => tool.name));
  for (const [profile, tools] of [
    ["universal", browserTools],
    ["reviewed", reviewedTools.filter(tool => shared.has(tool.name))]
  ]) {
    // Stop at the authorization boundary, after synchronous input checks and
    // before rendering, navigation, wait timers, or semantic reference lookup.
    let pageTouches = 0;
    const ui = createBrowserNavigation({url() { pageTouches++; return origin + "/"; }}, origin,
      async () => ({authenticated: false}), {
        policyProfile: profile, effectGate: createEffectGate(),
        approvedPage: path => profile === "universal" || path === "/",
        ...(profile === "reviewed" ? {product: dpBrowserSurfaces, readVisibleObject: assert.fail} : {artifacts, transfer: {}})
      });
    for (const {name, operation, inputSchema} of tools) {
      const key = profile + "/" + name;
      const validate = ajv.getValidator(inputSchema);
      const cases = [...new Map(examples(operation, inputSchema).map(input =>
        [JSON.stringify(witness(input)), input])).values()];
      counts[key] = {valid: 0, invalid: 0};
      for (const input of cases) {
        const schemaValid = validate(input).valid;
        counts[key][schemaValid ? "valid" : "invalid"]++;
        const result = await ui[operation](input);
        const refused = result.status === "INVALID_INPUT" ||
          (!schemaValid && ["INVALID_OFFSET", "FILE_TOO_LARGE", "FILE_HASH_MISMATCH"].includes(result.status));
        if (operation !== "file_put" && operation !== "artifact_list")
          assert.ok(["INVALID_INPUT", "AUTH_REQUIRED"].includes(result.status), key + ": " + result.status);
        if (schemaValid === refused)
          (mismatches[key] ??= []).push([schemaValid, result.status, witness(input)]);
        artifacts.clear();
      }
      assert.ok(counts[key].valid && counts[key].invalid, key);
      assert.equal(pageTouches, 0, key);
    }
  }
  if (process.env.D5_MEASUREMENT) t.diagnostic(JSON.stringify({counts, mismatches}));
  const measured = Object.fromEntries(Object.entries(mismatches).map(([key, cases]) =>
    [key, cases.map(row => hash(JSON.stringify(row))).sort()]));
  assert.deepEqual(measured, known, "Set D5_MEASUREMENT=1 to print changed witnesses");
});

const baseNames = [
  "auth_status", "authenticate", "browser_snapshot", "browser_observe", "browser_inspect_ref",
  "browser_act_ref", "browser_act_point", "browser_navigate", "browser_ready", "browser_preview",
  "browser_scroll", "browser_capture", "browser_batch", "artifact_list", "file_put"
];
const siteNames = ["site_list", "site_add", "site_update", "site_remove", "site_login", "site_close"];
const artifactNames = ["logout", "artifact_fetch", "artifact_view"];
const reviewedPrimaryNames = [
  "auth_status", "authenticate", "logout", "artifact_fetch", "artifact_view",
  "browser_snapshot", "browser_observe", "browser_inspect_ref", "browser_act_ref",
  "browser_navigate", "browser_ready", "browser_inspect_object", "browser_search_events",
  "browser_count_events", "browser_preview_query", "browser_preview", "browser_post_install_audit",
  "browser_click", "browser_select", "browser_hover", "browser_wait", "browser_fill", "browser_search",
  "browser_keypress", "browser_scroll", "browser_capture", "browser_batch", "browser_act_point",
  "artifact_list", "file_put", ...siteNames
];

function stubBinding(tools) {
  return {
    policyProfile: "universal", browserControlAvailable: () => true,
    ui: Object.fromEntries(tools.map(({operation}) => [operation, () => ({status: "OK"})])),
    readArtifact: () => ({status: "ARTIFACT_UNAVAILABLE"}), dispose() {}
  };
}

async function connect(t, options, adapter) {
  const events = [];
  const {server} = createBrowserMcpServer(null, {...options, onToolsListed: event => events.push(event)}, adapter);
  const [ct, st] = InMemoryTransport.createLinkedPair();
  const client = new Client({name: "d5-measurement", version: "1"});
  const stop = async () => { await client.close(); await server.close(); };
  t.after(stop);
  await server.connect(st);
  await client.connect(ct);
  return {client, stop, events};
}

const callBody = async (client, name, args = {}) =>
  JSON.parse((await client.callTool({name, arguments: args})).content[0].text);

test("tools/list advertises the measured contracts across six workspace states", async t => {
  const generic = {site_id: id, alias: "generic", kind: "generic", origin};
  const dp = {site_id: "00000000-0000-4000-8000-000000000002", alias: "reviewed",
    kind: "dp", generic: false, origin: "https://reviewed.invalid"};
  const records = [];
  const workspace = createBrowserWorkspace({
    owner: "owner", member: "member", resource: "https://service.invalid/mcp",
    registry: {
      list: () => records,
      select: (_member, selector) => ({site: records.find(record => record.site_id === selector)}),
      changing: () => false
    },
    preparePublic: async () => stubBinding(browserTools)
  });
  t.after(() => workspace.close());
  const states = {};
  async function measure(label, connection) {
    assert.deepEqual(connection.client.getServerCapabilities().tools, {});
    const {tools} = await connection.client.listTools();
    const event = connection.events.at(-1);
    assert.equal(event.digest, hash(JSON.stringify(tools)).slice(0, 16));
    assert.deepEqual(event.tools, tools.map(({name, description, inputSchema}) =>
      ({name, digest: hash(JSON.stringify([description, inputSchema])).slice(0, 10)})));
    states[label] = {tools, digest: event.digest, toolDigests: event.tools};
  }

  const options = {workspace, policyProfile: "universal", browserControlAvailable: () => false};
  const initial = await connect(t, options);
  assert.equal(workspace.publicContext.status().state, "idle");
  await measure("1. New connection", initial);
  assert.equal((await callBody(initial.client, "browser_navigate", {url: "https://public.invalid/"})).status, "OK");
  assert.equal(workspace.publicContext.status().state, "ready");
  await measure("2. Public navigate", initial);

  records.push(generic);
  assert.equal((await callBody(initial.client, "site_list")).sites.find(site => site.site_id === id).auth_state, "none");
  await measure("3. Generic signed out", initial);
  const pending = await workspace.registered.activate(id);
  const opening = workspace.beginSite({connection: "owner", member: "member", profile: generic,
    request: new URL(pending.login_url).searchParams.get("request"), prepare: () => stubBinding(browserTools)});
  assert.equal(await opening.verify(), true);
  assert.equal(workspace.registered.status(id).auth_state, "ready");
  await measure("4. Generic signed in", initial);

  // The reviewed primary is selected at server construction, as in the PC3 fixture.
  records.push(dp);
  const reviewed = stubBinding(reviewedTools);
  const primarySite = workspace.addPrimary(dp, Promise.resolve(reviewed), null, "ai");
  const adapter = {
    tools: [{name: "auth_status", description: "Read native authentication state",
      inputSchema: {type: "object", properties: {}, additionalProperties: false}}],
    reviewedBrowserTools: reviewedTools,
    createReadGateway: () => ({close() {}, state: () => "ACTIVE"})
  };
  const reviewedOptions = {workspace, primarySite, policyProfile: "reviewed", browserUi: reviewed.ui,
    readArtifact: reviewed.readArtifact, initiallyAuthenticated: true, logoutCurrent() {}};
  await initial.stop();
  const beforeReconnect = await connect(t, reviewedOptions, adapter);
  assert.equal(workspace.registered.status(dp.site_id).auth_state, "ready");
  assert.equal(workspace.publicContext.status().state, "ready");
  await measure("5. Reviewed DP primary plus public", beforeReconnect);

  await beforeReconnect.stop();
  const replacement = await connect(t, reviewedOptions, adapter);
  await measure("6. Same-owner in-memory reconnect", replacement);
  if (process.env.D5_MEASUREMENT) t.diagnostic(JSON.stringify({states}));
  assert.deepEqual(Object.values(states).map(state => state.tools.map(tool => tool.name)), [
    [...baseNames, ...siteNames],
    [...baseNames, ...artifactNames, ...siteNames],
    [...baseNames, ...artifactNames, ...siteNames],
    [...baseNames, ...artifactNames, ...siteNames],
    reviewedPrimaryNames,
    reviewedPrimaryNames
  ]);
  assert.deepEqual(Object.values(states).map(state => state.digest), [
    "f5fb73cd172d099c", "e09c1e01f02c9cdb", "e09c1e01f02c9cdb", "e09c1e01f02c9cdb",
    "1f533dab7b15e277", "1f533dab7b15e277"
  ]);
  assert.deepEqual(states["6. Same-owner in-memory reconnect"], states["5. Reviewed DP primary plus public"]);
});

test("artifact_fetch and browser_preview expose the measured response shapes", async t => {
  const pixels = Buffer.from([0xff, 0xd8, 0xff, 0xd9]);
  const masks = [];
  const page = {
    url: () => origin + "/",
    locator: () => ({count: async () => 0}),
    viewportSize: () => ({width: 320, height: 200}),
    screenshot: async ({mask}) => {
      masks.push(await Promise.all(mask.map(locator => locator.count())));
      return Buffer.from(pixels);
    }
  };
  const ui = createBrowserNavigation(page, origin, async () => ({authenticated: true}), {
    policyProfile: "universal", effectGate: createEffectGate(), captureAllowed: () => true, artifacts: {}
  });
  let size = 16;
  const {client} = await connect(t, {browserUi: ui, policyProfile: "universal", browserControlAvailable: () => true,
    readArtifact: async () => {
      const bytes = Buffer.alloc(size, 42);
      return {status: "OK", data: {bytes, metadata: {id, bytes: size, mime_type: "image/png", sha256: hash(bytes)}}};
    }
  });
  const fetch = arguments_ => client.callTool({name: "artifact_fetch", arguments: {id, ...arguments_}});
  const small = await fetch();
  assert.equal(small.isError, false);
  assert.deepEqual(small.content.map(item => item.type), ["resource"]);
  assert.equal(small.structuredContent, undefined);
  const explicit = await fetch({limit: 1024});
  size = 512 * 1024 + 1;
  const large = await fetch();
  for (const [result, complete, nextOffset] of [[explicit, true, null], [large, false, 512 * 1024]]) {
    assert.equal(result.isError, false);
    assert.deepEqual(result.content.map(item => item.type), ["resource", "text"]);
    assert.deepEqual(result.structuredContent, JSON.parse(result.content[1].text));
    assert.equal(result.structuredContent.is_final_chunk, complete);
    assert.equal(result.structuredContent.next_offset, nextOffset);
    assert.equal(result.structuredContent.chunk_sha256, hash(Buffer.from(result.content[0].resource.blob, "base64")));
  }
  const preview = await client.callTool({name: "browser_preview", arguments: {}});
  assert.equal(preview.isError, false);
  assert.deepEqual(preview.content.map(item => item.type), ["image", "text"]);
  assert.deepEqual(masks, [[0]]);
  assert.equal(JSON.parse(preview.content[1].text).data.masked, true);
});
