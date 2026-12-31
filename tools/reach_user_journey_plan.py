#!/usr/bin/env python3
"""Reach user-journey plan: builds the assertion plan from the gate contracts, the source and the authored spec.

No network, no product call, no PASS authority. It refuses to build when a gate text, a served tool, a schema value, a Portal
page or action, an operator command or a configuration key has no assertion, or changed since somebody reviewed it.

  check               build, and compare with the committed files
  write               build and write them; never accepts a changed text or schema by itself
  accept ID...        record that these changed items were read again and their assertions still hold
  inventory           what the source offers and where it is checked
  schedule            order, parallel lanes and a modelled critical path (no measured time)
"""
from __future__ import annotations
import argparse, hashlib, json, re, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reach_user_journey_spec as spec

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / "docs"
CORE = "poc/reach-core/crates/reach-core/src/"
GATE = "poc/reach-core/crates/reach-gateway/src/"
CONTRACT = "poc/reach-core/contract/gateway_catalog.json"
OUT, MACHINE, PROGRESS = DOC / "REACH_USER_JOURNEY_MATRIX.md", DOC / "reach-user-journey-plan.json", DOC / "reach-user-journey-progress-template.json"
REVIEWED = ROOT / "tools/reach_user_journey_reviewed.json"
SECONDS_PER_CALL = 4.5  # one AI turn and its call: 13 to 16 calls in 60 to 65 s, dev, 2026-12-21
SOURCES = {
    "docs/FULL_USER_E2E.md": r"U\d\d", "docs/SURFACE_RECONCILIATION.md": r"S\d\d", "docs/PRODUCT_SPEC.md": r"(?:PH-|API-|RDP-)?FR-\d\d",
    "docs/TEST_PLAN.md": r"(?:SOC-T\d\d|PH-T\d\d|W\d+|NR-T\d\d|API-T\d\d|ARCH-\d\d|T\d\d|T-DET|C43|C45|AL-\d\d|DG-\d\d|RW-\d\d|ID-\d\d|BUILD-\d\d|CALL-\d\d|LOGIN-\d\d|RESTART-\d\d|E2E-0[123])(?: \(A-[^)]+\))?",
    "docs/WORK_BINDING_ROLLOUT.md": r"V[1-8]",
}
ALSO_READ = ["docs/A4_E2E_REQUESTS.md", "docs/NATIVE_API_SCOPE.md", "docs/ROADMAP.md", "docs/WORK_SESSION_CONTRACT.md", "docs/TEAM_ADMINISTRATION.md", "docs/REACH_OPERATIONS.md",
             "docs/PORTAL_AUTHENTICATION_CONTRACT.md", "docs/REACH_PORTAL_UI_BASELINE.md", "docs/DECISIONS.md", ".engineering/release.yaml", ".engineering/execution-profile.yaml"]
KINDS = {"POS", "NEG", "REC", "REP", "EVD", "MEA"}
ENGINES = {"BR", "NA", "RD", "PO", "OP", "MC"}
CLIENTS = {"B": ["CHATGPT", "CLAUDE"], "1": ["ANY"], "P": ["PERSON"], "O": ["OPERATOR"], "T": ["TECH"]}
JOINING = {"and", "or", "with", "a", "b", "c", "the", "of", "to", "both"}


class PlanError(ValueError):
    pass


def text(path):
    return (ROOT / path).read_text(encoding="utf-8")


def digest(value):
    if not isinstance(value, str):
        value = json.dumps(value, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(value.encode()).hexdigest()


# The files that answer the areas only a Platform Administrator has.
SERVER_AREAS = ("platform.rs", "alerts.rs", "support.rs", "operating.rs")


def cut(source, start, end, what):
    try:
        return source.split(start, 1)[1].split(end, 1)[0]
    except IndexError:
        raise PlanError(f"source moved: {what}") from None


# ---------------------------------------------------------------- what the repository says
def gates():
    out = {}
    for path, pattern in SOURCES.items():
        for number, line in enumerate(text(path).splitlines(), 1):
            m = re.match(r"^\| (" + pattern + r") \| (.+)", line)
            if m:
                out.setdefault(m.group(1).split(" ")[0], []).append({"source": path, "line": number, "text": m.group(2).strip().rstrip("|").strip()})
    return out


def listed(portal):
    """Every task of Administration. The number the source declares has to be found, so that no way of writing one is overlooked."""
    body = cut(portal, "const TASKS:", "];", "administration tasks")
    found = re.findall(r'\("([^"]+)", "[^"]+", "(?:all|admin|server)"\)', body)
    declared = re.search(r"const TASKS: \[\(&str, &str, &str\); (\d+)\]", portal)
    if not declared or len(found) != int(declared.group(1)):
        raise PlanError(f"administration tasks: {len(found)} read, {declared and declared.group(1)} declared")
    return found


def arms(body, depth):
    """The names a `match` at this depth answers."""
    out = []
    for line in re.findall(r"^" + " " * depth + r'("[a-z-]+"(?: \| "[a-z-]+")*)(?: if [^=]*)? =>', body, re.M):
        out += re.findall(r'"([a-z-]+)"', line)
    return out


def administration():
    """What the portal asks of the JSON interface of Administration: each area that is read, each change that is sent."""
    api = text(GATE + "member/console/api.rs")
    out = {"read " + n for n in arms(cut(api, "    let answer = match area.as_str() {", "        area => match platform(", "Administration reads"), 8)}
    if 'if area == "password" {' in api:
        out.add("read password")
    aliases = {alias: name for name, alias in re.findall(r"use super::(\w+) as (\w+);", api)}
    writes = cut(api, "    let answer = match (area, action) {", "        (area, action) => match platform(", "Administration changes")
    rows = re.findall(r'^        \("([a-z-]+)", ("[a-z-]*"|action[^)]*\)?)\)', writes, re.M)
    if len(rows) != len(re.findall(r'^        \("', writes, re.M)) or '(area, action) == ("password", "")' not in api:
        raise PlanError("Administration changes: one is written in a way that is not read")
    out.add("write password")
    for area, action in rows:
        if action.startswith('"'):
            out.add(f"write {area}" + ("/" + action.strip('"') if action != '""' else ""))
        elif "@" in action:
            out |= {f"write {area}/{n}" for n in re.findall(r'"([a-z-]+)"', action)}
        else:
            route = re.search(rf'\("{area}", action\) =>\s*\{{?\s*(\w+)::write\(', writes)
            if not route:
                raise PlanError(f"Administration changes: {area} is handed on to a file nobody reads")
            name = route[1]
            try:
                body = text(GATE + "member/console/" + aliases.get(name, name) + ".rs")
            except (OSError, UnicodeError) as error:
                raise PlanError(f"Administration changes: cannot read {area}") from error
            starts = re.findall(r"^    [^ \n].*?match action \{|^    match action \{", body, re.M)
            if len(starts) != 1:
                raise PlanError(f"Administration changes: cannot identify actions of {area}")
            cases = cut(body, starts[0], "\n        _ =>", f"changes of {area}")
            names = arms(cases, 8)
            if not names or any(not arms(line, 8) for line in cases.splitlines() if re.match(r"^        \S.*=>", line)):
                raise PlanError(f"Administration changes: unreadable action in {area}")
            out |= {f"write {area}/{n}" for n in names}
            if 'action.strip_prefix("preview-")' in body:
                out |= {f"write {area}/preview-{n}" for n in names}
            if 'if action == "look" && !preview {' in body:
                out.add(f"write {area}/look")
    platform = text(CORE + "platform.rs")
    offers = set(re.findall(r'"([a-z]+)"', cut(platform, "fn offers(&self)", "\n    }\n", "areas of the server")))
    out |= {"read " + n for n in offers if n != "support"}
    sent = re.findall(r'"([a-z]+)" => self\.([a-z_]+)\(asker, action, input\)', cut(platform, "fn write<'a>(", "\n    }\n", "changes of the server"))
    if not sent or {a for a, _ in sent} - offers:
        raise PlanError("changes of the server: an area that is not offered")
    server = "".join(text(CORE + name) for name in SERVER_AREAS)
    for area, function in sent:
        names = arms(cut(server, f"async fn {function}(", "\n    }\n", f"changes of {area}"), 12)
        if not names:
            raise PlanError(f"changes of the server: none found for {area}")
        out |= {f"write {area}/{n}" for n in names}
    out |= {f"write {a}/{n}" for a, n in re.findall(r'"([a-z]+)" if action == "([a-z-]+)" =>', platform)}
    for area, module in re.findall(r'"([a-z]+)" => crate::([a-z_]+)::change\(self, asker, action, input\)', platform):
        out |= {f"write {area}/{n}" for n in arms(cut(text(CORE + module + ".rs"), "    match action {", "\n    }\n", f"changes of {area}"), 8)}
    if {a for a in offers if a != "health"} != {x[6:].split("/")[0] for x in out if x.startswith("write ")} & offers:
        raise PlanError("changes of the server: an area whose changes are not read")
    return sorted(out)


def surface():
    """Everything offered, read from the source. Each value is a sorted list, or a dict of them."""
    contract = json.loads(text(CONTRACT))
    runtime = text(CORE + "runtime.rs")
    base = re.search(r'const PROFILE: &str = "([a-z_]+)"', runtime)
    match = cut(runtime, "profile: match (desktop, native) {", "}", "served profiles")
    served = sorted({*re.findall(r'"([a-z_]+)"', match), base.group(1)} if base and "=> PROFILE" in match else [])
    if len(served) != 4:
        raise PlanError(f"served profiles changed: {served}")
    catalog = text(GATE + "catalog.rs")
    work = re.findall(r'"([a-z_]+)"', cut(catalog, "const WORK_TOOLS:", "];", "work tools"))
    derived = {f"{b}": n for b, n in re.findall(r'\(\s*"([a-z_]+)",\s*"([a-z_]+_with_native_preview)",?\s*\)', catalog)}
    frozen = {name: {t["name"]: t for t in tools} for name, tools in contract["profiles"].items()}
    frozen_names = {t for tools in frozen.values() for t in tools}
    preview = {"native_preview_query", "execute_operation"}
    profiles = {}
    for name in served:
        source = next((b for b, n in derived.items() if n == name), name)
        if source not in frozen:
            raise PlanError(f"served profile without a contract: {name}")
        profiles[name] = sorted({*frozen[source], *work, *(preview if name in derived.values() else ())})
    offered = {t for tools in profiles.values() for t in tools}
    schemas = {}
    for tools in frozen.values():
        for name, tool in tools.items():
            schemas.setdefault(name, tool)
    schemas["execute_operation"] = contract["work_operation"]
    schemas = {name: {k: v for k, v in tool.items() if k != "annotations"} for name, tool in schemas.items() if name in offered}
    native = text(CORE + "native.rs")
    operations = set(contract["work_operation"]["inputSchema"]["properties"]["operation_id"]["enum"])
    arms = cut(native, "fn operation_input(", "/// The parameters", "operations")
    accepted = {name for arm in re.findall(r'^        \(((?:"[a-z_.]+"(?: \| )?)+), ', arms, re.M) for name in re.findall(r'"([a-z_.]+)"', arm)}
    # The questions that name no tenant ID are taken before the others, by a list of their own.
    roster = cut(text(CORE + "native/roster.rs"), "pub(crate) fn ask(", "/// The question for the worker.", "tenant questions")
    accepted |= set(re.findall(r'^        "(work\.tenant\.[a-z]+)" (?:=>|if )', roster, re.M))
    if accepted != operations:
        raise PlanError(f"operations: offered and accepted differ: {sorted(accepted ^ operations)}")
    changes = re.findall(r'"([a-z_.]+)"', cut(native, "const CHANGE_ACTIONS:", "];", "change actions"))
    if len(changes) != int(re.search(r"CHANGE_ACTIONS: \[&str; (\d+)\]", native).group(1)):
        raise PlanError("change actions: count and list differ")
    model, portal = text(GATE + "member/console/model.rs"), text(GATE + "member/console/portal.rs")
    console, signs = text(GATE + "member/console.rs"), text(GATE + "member/console/sign_ins.rs")
    pages = set(re.findall(r'\("([a-z-]+)", "', cut(model, "const NAV:", "];", "Portal menu")))
    routes = set(re.findall(r'\.route\(\s*"([^"]+)"', console + portal))
    pages |= {n for n, r in {"team": "/native-login/member/portal/team", "password": "/native-login/member/password", "login": "/native-login/member/session", "factor": "/native-login/member/session/code", "public": "/reach", "docs": "/reach/docs"}.items() if r in routes}
    # Two pages that Administration leads to, which the menu does not name.
    pages |= {n for n, there in {"workspace-status": 'page == "workspace-status"' in portal, "sign-ins": 'const PAGE: &str = "sign-ins"' in signs}.items() if there}
    # A page of its own for each task of Administration, with what an administrator can change there.
    pages |= {f"administration/{n}" for n in listed(portal)}
    known_routes = {"/reach/connect/{client}", "/native-login/member/portal/", "/native-login/member/password", "/native-login/member/portal/password", "/native-login/member/portal/administration/{task}",
                    "/native-login/member/portal/team", "/native-login/member/join", "/native-login/member/session", "/native-login/member/session/code", "/reach", "/reach/docs", "/native-login/member/", "/native-login/member/pending", "/native-login/member/pending.js",
                    "/native-login/member/copy.js", "/native-login/member/logout", "/native-login/member/target", "/native-login/member/sites", "/native-login/member/batch", "/native-login/member/portal/{page}", "/native-login/member/portal",
                    "/native-login/member/reach.css", "/native-login/member/assets/portal.js", "/native-login/member/assets/portal.css", "/native-login/member/assets/reach-favicon.svg"}
    if routes - known_routes:
        raise PlanError(f"Portal route without a check: {sorted(routes - known_routes)}")
    actions = set(re.findall(r'^        "([a-z_]+)"(?: if [^=]*)? =>', cut(portal, 'match get("action")?.as_str() {', "_ => return Err", "Portal actions"), re.M))
    actions |= set(re.findall(r'Some\("([a-z_]+)"\) =>', cut(signs, "match action {", "\n        _ => status", "sign-in actions")))
    groups, applications = text(GATE + "member/console/groups.rs"), text(GATE + "member/console/applications.rs")
    # What an administrator does in a group and a person with an application, each asked of a page's own address.
    actions |= {"groups/" + name for name in re.findall(r'^        "([a-z-]+)" =>', cut(groups, "    match action {", "\n        _ => Err", "group actions"), re.M)}
    actions |= {"applications/" + name for name in re.findall(r'^        "([a-z-]+)" =>', cut(applications, "    match action {", "\n        _ => Err", "application actions"), re.M)}
    site = cut(console, "async fn site_action(", '_ => return Err("CONNECT_VIA_ASSISTANT")', "site actions")
    actions |= {"site:" + name for arm in re.findall(r"^            Some\(((?:\"[a-z]+\"(?: \| )?)+)\)", site, re.M) for name in re.findall(r'"([a-z]+)"', arm)}
    main = text(CORE + "main.rs")
    commands = {c for c in re.findall(r'usage: reach-core ([a-z][a-z-]+) CONFIG', main) if c != "native-builds"}
    builds = re.search(r'usage: reach-core native-builds CONFIG ([^"]+)"', main)
    commands |= {"native-builds " + part.split()[0] for part in builds.group(1).split(" | ")} if builds else set()
    account = re.search(r'usage: reach-core account ([^("]+)', main)
    commands |= {"account " + part.split()[0] for part in account.group(1).split(" | ")} if account else set()
    commands |= {"team " + name for name in re.findall(r'\["team", "([a-z]+)", "--config"', main)}
    commands |= {p.name for p in (ROOT / "poc/reach-core/deploy").glob("*.sh") if not p.name.startswith("test-") and p.name != "deploy-lib.sh"}
    config = cut(text(CORE + "config.rs"), "pub struct Config {", "\n}\n", "configuration")
    # What is only for tests, or not read from the file, is not a key.
    keys = re.findall(r"^    pub\(crate\) ([a-z0-9_]+):", re.sub(r"    #\[(?:cfg\(test\)|serde\(skip\))\]\n(?:    #\[[^\n]*\n)*    pub\(crate\) [a-z0-9_]+:[^\n]*\n", "", config), re.M)
    facets = {}
    for field in spec.FACETS:
        tool, path = field.split(".", 1)
        facets[field] = sorted(values(schemas[tool]["inputSchema"], path.split(".")))
    for tool, body in schemas.items():  # a closed list nobody named is a gap too
        for path in enumerated(body["inputSchema"]):
            field = f"{tool}.{path}"
            if field not in spec.FACETS and not re.search(r"(^|\.)(role|surface|operation_id|drop)$|\.steps\.args\.|\.expect\.", field):
                raise PlanError(f"listed values without a check: {field}")
    return {"profiles": profiles, "contract_only_profiles": sorted(set(frozen) - set(profiles)), "tools": sorted(offered), "contract_only_tools": sorted(frozen_names - offered), "schemas": schemas, "facets": facets,
            "operations": sorted(operations), "changes": sorted(changes), "portal_pages": sorted(pages), "portal_actions": sorted(actions), "admin_api": administration(), "commands": sorted(commands), "config": sorted(keys),
            "frozen_native": [json.loads(contract["nativeCatalog"])[i]["operation"]["operation_id"] for i in range(len(json.loads(contract["nativeCatalog"])))]}


def parts(schema):
    yield schema
    for key in ("oneOf", "allOf", "anyOf"):
        for inner in schema.get(key, []):
            yield from parts(inner)
    for key in ("items", "then", "else"):
        if isinstance(schema.get(key), dict):
            yield from parts(schema[key])


def values(schema, path):
    found = set()
    for part in parts(schema):
        if not path:
            found |= {str(v) for v in part.get("enum", [])} | ({str(part["const"])} if "const" in part else set())
        else:
            inner = part.get("properties", {}).get(path[0])
            if isinstance(inner, dict):
                found |= values(inner, path[1:])
    return found


def enumerated(schema, prefix=""):
    found = set()
    for part in parts(schema):
        if prefix and (len(part.get("enum", [])) > 1):
            found.add(prefix)
        for name, inner in part.get("properties", {}).items():
            if isinstance(inner, dict):
                found |= enumerated(inner, f"{prefix}.{name}" if prefix else name)
    return found


# ---------------------------------------------------------------- the authored part, parsed and judged
def assertions():
    out = {}
    for step, lines in spec.ASSERT.items():
        for line in lines:
            try:
                head, refs, what = (x.strip() for x in line.split("|", 2))
                letter, kind, engine, clients, targets, roles = head.split()
            except ValueError:
                raise PlanError(f"{step}: unreadable line: {line[:60]}") from None
            if kind not in KINDS or engine not in ENGINES or clients not in CLIENTS or len(what) < 25 or not re.fullmatch(r"[a-y]", letter) or not re.fullmatch(r"[MWNAXZOP]+", roles):
                raise PlanError(f"{step}-{letter}: bad fields or too short to be checked")
            key = f"{step}-{letter}"
            if key in out:
                raise PlanError(f"{key}: twice")
            out[key] = {"step": step, "kind": kind, "engine": engine, "clients": clients, "targets": targets.split("+"), "roles": roles, "gates": refs.split(), "what": what}
        meta = spec.STEPS[step]
        kinds = {a["kind"] for a in out.values() if a["step"] == step}
        excused = set(meta["skip"].split())
        for kind in ("POS", "NEG", "REC"):
            if (kind in kinds) == (kind in excused):
                raise PlanError(f"{step}: {kind} is {'excused but present' if kind in kinds else 'missing and not excused'}")
        if meta["owns"]:
            out[f"{step}-z"] = {"step": step, "kind": "CLN", "engine": "OP", "clients": "1", "targets": ["DEV"], "roles": "O", "gates": [], "what": "Ended by this run and read back as gone: " + ", ".join(meta["owns"])}
    return out


def level(a, mode):
    return "L2" if a["clients"] == "T" and set(a["targets"]) <= {"FIX"} or a["targets"] == ["FIX"] or mode == "TECH" else "L3"


def cells(plan_assertions):
    out = []
    for key, a in plan_assertions.items():
        meta = spec.STEPS[a["step"]]
        for client in CLIENTS[a["clients"]]:
            for target in a["targets"]:
                out.append({"cell": re.sub(r"[.]", "-", key).upper() + f"_{client}_{target.replace('/', '-OR-')}", "assertion": key, "client": client, "target": target, "level": level(a, meta["mode"]), "mandatory": meta["mode"] != "DEFERRED",
                            "needs": meta["needs"] + (["CHATGPT"] if client == "CHATGPT" else [])})
    names = [c["cell"] for c in out]
    if len(names) != len(set(names)) or any(not re.fullmatch(r"[A-Z][A-Z0-9_-]{1,79}", n) for n in names):
        raise PlanError("cell names are not unique or not usable in the evidence schema")
    return out


def judge(found_gates, offered, known):
    """Every way in which the plan could be silently incomplete. Returns the problems, not the first one."""
    bad = []
    def ids(value):
        for ref in value.split():
            if ref not in known:
                bad.append(f"unknown assertion {ref}")
            yield ref
    used = {g for a in known.values() for g in a["gates"]}
    bad += [f"gate without an assertion: {g}" for g in sorted(set(found_gates) - used)] + [f"assertion names an unknown gate: {g}" for g in sorted(used - set(found_gates))]
    for gate in [g for g in found_gates if re.fullmatch(r"[US]\d\d", g)]:
        rest = found_gates[gate][0]["text"]
        for phrase, refs in spec.CLAUSES.get(gate, []):
            if phrase not in rest:
                bad.append(f"{gate}: phrase is not in the gate text: {phrase}")
            rest = rest.replace(phrase, " ", 1)
            for ref in ids(refs):
                if ref in known and gate not in known[ref]["gates"]:
                    known[ref]["gates"].append(gate)
        left = [w for w in re.findall(r"[A-Za-z0-9]+", rest) if w.lower() not in JOINING]
        if left:
            bad.append(f"{gate}: no assertion for: {' '.join(left)}")
    def route(what, have, routes):
        bad.extend(f"{what} without a check: {x}" for x in sorted(set(have) - set(routes)))
        bad.extend(f"{what} is routed but no longer offered: {x}" for x in sorted(set(routes) - set(have)))
        for refs in routes.values():
            list(ids(refs))
    route("tool", offered["tools"], spec.TOOL_ROUTE)
    route("operation", offered["operations"], spec.OPERATION_ROUTE)
    route("object change", offered["changes"], spec.CHANGE_ROUTE)
    route("Portal page", offered["portal_pages"], spec.PORTAL_PAGES)
    route("Portal action", offered["portal_actions"], spec.PORTAL_ACTIONS)
    route("Administration request", offered["admin_api"], spec.ADMIN_API)
    route("operator command", offered["commands"], spec.OPERATOR_COMMANDS)
    route("configuration key", offered["config"], {k: a for a, keys in spec.CONFIG_KEYS.items() for k in keys.split()})
    for field, routes in spec.FACETS.items():
        route(field, offered["facets"][field], {v: a for a, vs in routes.items() for v in vs.split()})
    if set(offered["contract_only_tools"]) != spec.CONTRACT_ONLY_TOOLS:
        bad.append(f"tools of the contract that nobody is served: {offered['contract_only_tools']}")
    list(ids(" ".join([spec.CONTRACT_ONLY_CHECK, *spec.AT_LEAST, *spec.AUTHORITY_CELLS, *spec.LIMITS, *spec.NO_LIMIT])))
    # A measurement without a number that decides it would be a PASS for having been taken.
    for key in sorted(k for k, a in known.items() if a["kind"] == "MEA"):
        if (key in spec.LIMITS) == (key in spec.NO_LIMIT):
            bad.append(f"measurement needs its limits, or the reason why it has none, and not both: {key}")
    bad += [f"limits for something that is no measurement: {k}" for k in [*spec.LIMITS, *spec.NO_LIMIT] if k in known and known[k]["kind"] != "MEA"]
    bad += [f"{k}: a limit is a name with '<=' or '>=' and a number: {n}" for k, rows in spec.LIMITS.items() for n, (how, v) in rows.items() if how not in ("<=", ">=") or not isinstance(v, (int, float))]
    if len(offered["frozen_native"]) != 66:
        bad.append("the frozen Native contract no longer has 66 operations")
    bad += [f"open gate that does not exist: {g}" for g in spec.OPEN_GATES if g not in found_gates]
    for step, meta in spec.STEPS.items():
        bad += [f"{step}: unknown step {s}" for s in meta["after"] if s not in spec.STEPS] + [f"{step}: unknown prerequisite {n}" for n in meta["needs"] if n not in spec.PREREQS]
        if step not in spec.GOALS:
            bad.append(f"{step}: no goal for the acting person")
    return bad


def reviewed_items(found_gates, offered):
    items = {g: digest([r["text"] for r in rows]) for g, rows in found_gates.items()}
    items.update({"tool:" + n: digest(s) for n, s in offered["schemas"].items()})
    items["work-tools"] = digest(cut(text(GATE + "catalog.rs"), "fn work_tools()", "fn add_argument", "work tools"))
    items["A4"] = digest(text("docs/A4_E2E_REQUESTS.md"))
    items["release"] = digest(text(".engineering/release.yaml") + text(".engineering/execution-profile.yaml"))
    return items


def build(review=True):
    found, offered, known = gates(), surface(), assertions()
    bad = judge(found, offered, known)
    items = reviewed_items(found, offered)
    if review:
        seen = json.loads(REVIEWED.read_text()) if REVIEWED.exists() else {}
        bad += [f"changed since it was reviewed: {k} (read it again, adjust the assertions, then: accept {k})" for k in sorted(items) if seen.get(k) != items[k]]
        bad += [f"reviewed but gone: {k}" for k in sorted(set(seen) - set(items))]
    if bad:
        raise PlanError("\n".join(bad))
    listed = cells(known)
    supplemental = {}
    for number, line in enumerate(text("docs/TEST_PLAN.md").splitlines(), 1):
        m = re.match(r"^\| ([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*\d) \| (.+)", line)
        if m and m.group(1) not in found:
            supplemental.setdefault(m.group(1), []).append(number)
    counts = {"steps": len(spec.STEPS), "assertions": len(known), "cells": len(listed), "cells_L3": sum(c["level"] == "L3" and c["mandatory"] for c in listed), "cells_L2": sum(c["level"] == "L2" and c["mandatory"] for c in listed),
              "cells_later": sum(not c["mandatory"] for c in listed), "gate_ids": len(found), "gate_clauses": sum(map(len, spec.CLAUSES.values())), "served_profiles": len(offered["profiles"]), "served_tools": len(offered["tools"]),
              "served_profile_tool_pairs": sum(map(len, offered["profiles"].values())), "contract_only_profiles": len(offered["contract_only_profiles"]), "contract_only_tools": len(offered["contract_only_tools"]),
              "schema_values": sum(map(len, offered["facets"].values())), "operations": len(offered["operations"]), "object_changes": len(offered["changes"]), "portal_pages": len(offered["portal_pages"]),
              "portal_actions": len(offered["portal_actions"]), "admin_requests": len(offered["admin_api"]), "operator_commands": len(offered["commands"]), "configuration_keys": len(offered["config"]), "frozen_native": 66, "historical_table_ids": len(supplemental)}
    where = {g: sorted(k for k, a in known.items() if g in a["gates"]) for g in found}
    routes = {"tools": spec.TOOL_ROUTE, "operations": spec.OPERATION_ROUTE, "object_changes": spec.CHANGE_ROUTE, "portal_pages": spec.PORTAL_PAGES, "portal_actions": spec.PORTAL_ACTIONS, "admin_requests": spec.ADMIN_API, "operator_commands": spec.OPERATOR_COMMANDS,
              "configuration_keys": {k: a for a, keys in spec.CONFIG_KEYS.items() for k in keys.split()}, "schema_values": {f"{f}={v}": a for f, r in spec.FACETS.items() for a, vs in r.items() for v in vs.split()}}
    return {"version": 2, "counts": counts, "source_hashes": {f: hashlib.sha256((ROOT / f).read_bytes()).hexdigest() for f in [*SOURCES, *ALSO_READ, CONTRACT, CORE + "native.rs", CORE + "runtime.rs", CORE + "config.rs", CORE + "main.rs",
            GATE + "catalog.rs", GATE + "member/console.rs", *(str(p.relative_to(ROOT)) for p in sorted((ROOT / GATE / "member/console").glob("*.rs"))),
            *(CORE + name for name in SERVER_AREAS)]},
            "at_least": spec.AT_LEAST, "limits": spec.LIMITS, "no_limit": spec.NO_LIMIT, "authority": {"kinds": spec.AUTHORITY_KINDS, "cells": spec.AUTHORITY_CELLS}, "prerequisites": {k: dict(zip(("missing", "who", "state_20261225", "smallest_action"), v)) for k, v in spec.PREREQS.items()},
            "steps": {s: {**m, "goal": spec.GOALS[s]} for s, m in spec.STEPS.items()}, "assertions": known, "cells": listed, "gates": {g: {"references": rows, "assertions": where[g]} for g, rows in found.items()}, "open_gates": spec.OPEN_GATES, "clauses": {g: [{"text": t, "assertions": r.split()} for t, r in c] for g, c in spec.CLAUSES.items()},
            "surface": {k: v for k, v in offered.items() if k != "schemas"}, "routes": routes, "historical_table_ids": supplemental}


# ---------------------------------------------------------------- order and time
def minutes(plan, step):
    est = dict(x.split("=") for x in plan["steps"][step]["est"].split())
    n = sum(1 for c in plan["cells"] if plan["assertions"][c["assertion"]]["step"] == step)
    return {"prepare": 3.0, "act": round(int(est.get("calls", 0)) * SECONDS_PER_CALL / 60, 1), "human": float(est.get("human", 0)), "report": float(est.get("author", 0)), "fixed": float(est.get("hold", 0)), "record": round(0.25 * n, 1)}


def schedule(plan, lanes=6, without=(), measured=None):
    """List scheduling over the dependencies and the locks. A model with one measured input (SECONDS_PER_CALL)."""
    run = [s for s, m in plan["steps"].items() if m["mode"] != "DEFERRED"]
    dropped = {s for s in run if set(plan["steps"][s]["needs"]) & set(without)}
    while True:  # what stands on a dropped step cannot run either
        more = {s for s in run if s not in dropped and set(plan["steps"][s]["after"]) & dropped}
        if not more:
            break
        dropped |= more
    todo = [s for s in run if s not in dropped]
    measured = measured or {}
    time_of = {s: measured.get(s) or sum(minutes(plan, s).values()) for s in todo}
    after = {s: [a for a in plan["steps"][s]["after"] if a in todo] for s in todo}
    follow = {s: [t for t in todo if s in after[t]] for s in todo}
    memo = {}
    def tail(s):
        if s not in memo:
            memo[s] = time_of[s] + max((tail(t) for t in follow[s]), default=0)
        return memo[s]
    if not todo:
        return {"steps": 0, "left_out": sorted(dropped)}
    now, active, done, rows = 0.0, [], {}, []
    while len(done) < len(todo):
        for s in sorted((s for s in todo if s not in done and all(a in done for a in after[s]) and s not in [x[1] for x in active]), key=lambda s: -tail(s)):
            held = [lock for _, other in active for lock in plan["steps"][other]["locks"]]
            clash = any(h.split(":")[0] == w.split(":")[0] and "X" in (h[-1], w[-1]) for h in held for w in plan["steps"][s]["locks"])
            if len(active) < lanes and not clash:
                active.append((now + time_of[s], s)); rows.append((round(now), round(now + time_of[s]), s))
        end, step = min(active); active.remove((end, step)); done[step] = end; now = end
    chain, s = [], max(todo, key=tail)
    while s:
        chain.append(s); s = max(follow[s], key=tail, default=None)
    return {"basis": "MODEL: call time measured on 2026-12-21, everything else assumed until a pilot is recorded", "lanes": lanes, "steps": len(todo), "steps_measured": len(set(measured) & set(todo)), "left_out": sorted(dropped), "one_after_another_min": round(sum(time_of.values())), "in_parallel_min": round(now), "longest_chain_min": round(sum(time_of[x] for x in chain)), "longest_chain": chain, "rows": rows,
            "by_stage_min": {k: round(sum(minutes(plan, s)[k] for s in todo)) for k in ("prepare", "act", "human", "report", "fixed", "record")}}


# ---------------------------------------------------------------- output
def esc(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


def render(plan):
    c, s = plan["counts"], plan["surface"]
    lines = ["# Reach integrated user-journey matrix", "", "Generated by `tools/reach_user_journey_plan.py write` from the gate contracts, the source and `tools/reach_user_journey_spec.py`. A plan, not a result: nothing here was run and nothing here is a PASS. [How to run it](REACH_USER_JOURNEY_RUNBOOK.md). FULL_USER_E2E and SURFACE_RECONCILIATION govern.", "",
             "**The acting person must not read this file before a formal run**: it holds the expected answers. They get `reach_user_journey_run.py card --for actor`.", "",
             "Counts: " + ", ".join(f"{k}={v}" for k, v in c.items()) + ".", "", "Kinds: POS works, NEG refused, REC recovery, REP repetition, EVD evidence, MEA measured, CLN ended and read back. Engines: BR browser, NA Native API, RD Windows, PO Portal, MC MCP, OP operator. Clients: B ChatGPT and Claude each, 1 either, P a person's browser, O operator, T technical harness (never L3 user evidence). Roles: M member, W second Work, N other member, A Team Admin, X other team's admin, Z access ended, O operator.", ""]
    mission = ""
    for step, meta in plan["steps"].items():
        if step.split(".")[0] != mission:
            mission = step.split(".")[0]; lines += [f"## {mission}", ""]
        lines += [f"### {step} · {meta['mode']}", "", meta["goal"], "", f"After: {', '.join(meta['after']) or 'nothing'}. Needs: {', '.join(meta['needs']) or 'nothing'}. Locks: {', '.join(meta['locks']) or 'none'}. Model: {meta['est']}.", "", "| | Kind | Engine | Client | Target | Role | Has to be observed | Gates |", "|---|---|---|---|---|---|---|---|"]
        for key, a in plan["assertions"].items():
            if a["step"] == step:
                lines.append(f"| {key[-1]} | {a['kind']} | {a['engine']} | {a['clients']} | {' + '.join(a['targets'])} | {a['roles']} | {esc(a['what'])} | {' '.join(a['gates'])} |")
        lines.append("")
    lines += ["## Prerequisites", "", "| Key | What | Who | State on 2026-12-25 | Smallest action | Steps |", "|---|---|---|---|---|---|"]
    for key, p in plan["prerequisites"].items():
        lines.append(f"| {key} | {esc(p['missing'])} | {p['who']} | {esc(p['state_20261225'])} | {esc(p['smallest_action'])} | {'every ChatGPT cell' if key == 'CHATGPT' else 'every step' if key == 'SERVED' else ' '.join(s for s, m in plan['steps'].items() if key in m['needs'])} |")
    lines += ["", "## Release gates, clause by clause", "", "| Gate | Phrase | Assertions |", "|---|---|---|"]
    lines += [f"| {g} | {esc(x['text'])} | {' '.join(x['assertions'])} |" for g, rows in plan["clauses"].items() for x in rows]
    lines += ["", "## Gates that these cells cannot settle", "", "| Gate | Why |", "|---|---|"] + [f"| {g} | {esc(w)} |" for g, w in plan["open_gates"].items()]
    lines += ["", "## Every gate ID", "", "| ID | Source | Assertions |", "|---|---|---|"]
    lines += [f"| {g} | {', '.join(r['source'].split('/')[-1] + ':' + str(r['line']) for r in v['references'])} | {' '.join(v['assertions'])} |" for g, v in plan["gates"].items()]
    lines += ["", "## What the product serves", "", "Read from the source. The two rows marked contract only are frozen shapes of the earlier gateway: no member is offered them, so they have regression tests and no live run.", "", "| Profile | Tools |", "|---|---:|"]
    lines += [f"| {n} | {len(t)} |" for n, t in s["profiles"].items()] + [f"| contract only: {', '.join(s['contract_only_profiles'])} | 0 served |", f"| contract only tools: {', '.join(s['contract_only_tools'])} | 0 served |"]
    for title, routes in plan["routes"].items():
        lines += ["", f"### {title.replace('_', ' ').capitalize()}", "", "| Item | Assertions |", "|---|---|"] + [f"| {esc(k)} | {v} |" for k, v in sorted(routes.items())]
    lines += ["", "### Frozen Native contract (66, regression only)", "", ", ".join(s["frozen_native"]) + "."]
    lines += ["", "## Technical and historical table rows of TEST_PLAN", "", "Covered by J10.03 on the exact candidate. An earlier PASS is not carried over.", "", ", ".join(f"{k} ({', '.join(map(str, v))})" for k, v in plan["historical_table_ids"].items()) + "."]
    return "\n".join(lines) + "\n"


def progress(plan):
    return {"schema": 2, "plan_sha256": digest(plan), "note": "First state of a run: every cell NOT_RUN. The run itself lives in the ledger of tools/reach_user_journey_run.py, not in a copy of this file.", "cells": [{**c, "status": "NOT_RUN"} for c in plan["cells"]]}


def lined(value):
    """JSON with one entry a line, so that a review shows what changed."""
    one = lambda v: json.dumps(v, ensure_ascii=False)
    rows = []
    for key, inner in value.items():
        if isinstance(inner, dict) and inner:
            rows.append(f"{one(key)}: {{\n" + ",\n".join(f"  {one(k)}: {one(v)}" for k, v in inner.items()) + "\n }")
        elif isinstance(inner, list) and inner:
            rows.append(f"{one(key)}: [\n" + ",\n".join("  " + one(v) for v in inner) + "\n ]")
        else:
            rows.append(f"{one(key)}: {one(inner)}")
    return "{\n " + ",\n ".join(rows) + "\n}\n"


def outputs(plan):
    return [(OUT, render(plan)), (MACHINE, lined(plan)), (PROGRESS, lined(progress(plan)))]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=["check", "write", "accept", "inventory", "schedule"])
    parser.add_argument("items", nargs="*")
    parser.add_argument("--lanes", type=int, default=6)
    parser.add_argument("--without", default="", help="schedule: comma-separated prerequisites that are not there")
    args = parser.parse_args()
    try:
        if args.action == "accept":
            items = reviewed_items(gates(), surface())
            seen = json.loads(REVIEWED.read_text()) if REVIEWED.exists() else {}
            unknown = [i for i in args.items if i not in items and i not in seen]
            if unknown or not args.items:
                raise PlanError(f"name existing items: {unknown}")
            for item in args.items:
                if item in items:
                    seen[item] = items[item]
                else:
                    del seen[item]
            REVIEWED.write_text(json.dumps(seen, indent=0, sort_keys=True) + "\n")
            print("ACCEPTED", len(args.items)); return 0
        plan = build()
        if args.action == "inventory":
            print(json.dumps(plan["surface"], indent=1)); return 0
        if args.action == "schedule":
            print(json.dumps(schedule(plan, args.lanes, [x for x in args.without.split(",") if x]), indent=1)); return 0
        for path, content in outputs(plan):
            if args.action == "write":
                path.write_text(content, encoding="utf-8")
            elif not path.exists() or path.read_text(encoding="utf-8") != content:
                raise PlanError(f"{path.name} is not what the sources give; look at the difference, then write")
    except PlanError as error:
        print("REACH_USER_JOURNEYS=REFUSED"); print(error); return 1
    print("REACH_USER_JOURNEYS=STATIC_ONLY", json.dumps(plan["counts"])); return 0


if __name__ == "__main__":
    raise SystemExit(main())
