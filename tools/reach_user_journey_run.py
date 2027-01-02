#!/usr/bin/env python3
"""Ledger of one Reach user-journey run: what was done, by whom, with which proof, and what is left.

It touches no product and performs no step. It gives work out, takes results in, and refuses results that do not prove what they
claim. A PASS here is the entry of somebody who acted; the release gates stay with FULL_USER_E2E, SURFACE_RECONCILIATION and
tools/user_acceptance_contract.py.

  init DIR --candidate SHA --served SHA --runtime NAME [--mode pilot|formal]
  prereq KEY open|closed --note TEXT          a login, approval, person or host is there, or is not
  next [--client C]                           what can start now, what waits, and for what
  claim STEP --who NAME [--minutes N]         take a step and its locks; claim again to keep it; release STEP --who NAME
        [--despite TEXT]                      in a formal run a step waits for the ones before it. With a reason it can be tried
                                              all the same, and then nothing in it can be a PASS
  card STEP --for actor|auditor               the request for the acting person, or the expected results for the auditor
  record FILE|-                               one batch of results, all or nothing; the same batch twice is one batch
  reuse CELL --from CELL --observed T --readback T
  effect begin ID --cell C --object O --what T | effect settle ID STATE --note T
  own add ID --kind K --step S | own end ID --readback T
  ended add ID --kind K --note T | ended probe ID WHEN denied|alive --note T
  block CELL... --why CLASS --need KEY --tried T
  finding add ID --cell C --severity P0..P3 --text T | finding close ID --note T
  status [--left] [--json]    resume    verify    time    export --gate G [--acted-directly --real-surface]
"""
from __future__ import annotations
import argparse, hashlib, json, os, re, shutil, sqlite3, subprocess, sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import reach_user_journey_plan as planner
from reach_user_journey_secrets import SECRET

ROOT = Path(__file__).resolve().parents[1]
FINAL = ("PASS", "FAIL", "PARTIAL", "BLOCKED")
STAGES = ("prepare", "act", "upstream", "human", "load", "lock", "report", "recover", "clean")
WHY = ("APPROVAL", "LOGIN", "PERSON", "ACCOUNT", "HOST", "TARGET", "DECISION")
EFFECT = {"SENT": ("CONFIRMED", "REFUSED", "NOT_SENT", "UNKNOWN"), "UNKNOWN": ("CONFIRMED", "REFUSED", "NOT_SENT")}
AI = ("CHATGPT", "CLAUDE")
TABLES = """
create table cells(cell text primary key, status text not null, attempts int not null, failed int not null, reason text);
create table attempts(n integer primary key, cell text, outcome text, level text, batch text, body text);
create table evidence(sha text, cell text, client text, engine text, what text, bytes int, primary key(sha, cell));
create table claims(step text primary key, who text, until text, locks text);
create table effects(id text primary key, cell text, object text, what text, state text, note text);
create table owned(id text primary key, kind text, step text, state text, readback text);
create table ended(id text primary key, kind text, note text);
create table probes(id text, at text, result text, note text, primary key(id, at));
create table findings(id text primary key, cell text, severity text, text text, state text, note text);
create table prereqs(key text primary key, state text, note text);
create table times(step text, stage text, minutes real);
create table batches(id text primary key);
create table seen(kind text, name text, client text, primary key(kind, name, client));
"""


class Refused(ValueError):
    pass


def need(ok, why):
    if not ok:
        raise Refused(why)


def now():
    return datetime.now(timezone.utc)


def stamp(value):
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def when(value):
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        raise Refused(f"not a UTC time like 2026-12-25T01:02:03Z: {value}") from None


def said(value, least, what):
    # a Korean syllable says about as much as two Latin letters
    need(isinstance(value, str) and sum(1 + (ch > "\u2e80") for ch in value.strip()) >= least, f"{what}: say it in at least {least} characters")
    return value.strip()


class Ledger:
    """An append-only chain of events in one SQLite file. Tables are what the events say; verify() plays them again."""

    def __init__(self, folder):
        self.folder = Path(folder).resolve()
        need((self.folder / "run.sqlite").exists(), f"no run in {self.folder}")
        self.db = sqlite3.connect(self.folder / "run.sqlite", timeout=30, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("pragma synchronous=full")
        self.run = json.loads(self.db.execute("select body from events where seq=1").fetchone()[0])
        raw = (self.folder / "plan.json").read_bytes()
        need(hashlib.sha256(raw).hexdigest() == self.run["plan_sha256"], "plan.json of this run was changed")
        self.plan = json.loads(raw)
        self.cells = {c["cell"]: c for c in self.plan["cells"]}

    @classmethod
    def create(cls, folder, run, plan):
        folder = Path(folder).resolve()
        need(not folder.is_relative_to(ROOT), "keep the run outside the repository: it holds private evidence")
        need(not folder.exists() or not any(folder.iterdir()), "the folder is not empty")
        folder.mkdir(parents=True, exist_ok=True)
        os.chmod(folder, 0o700)
        (folder / "evidence").mkdir(mode=0o700)
        raw = json.dumps(plan, ensure_ascii=False, sort_keys=True).encode()
        (folder / "plan.json").write_bytes(raw)
        db = sqlite3.connect(folder / "run.sqlite", isolation_level=None)
        os.chmod(folder / "run.sqlite", 0o600)
        db.executescript("begin; create table events(seq integer primary key, at text, kind text, body text, prev text, hash text);" + TABLES + "commit;")
        db.execute("begin immediate")
        body = {**run, "plan_sha256": hashlib.sha256(raw).hexdigest(), "cells": [c["cell"] for c in plan["cells"]]}
        cls.append(db, "init", body)
        db.execute("commit"); db.close()
        return cls(folder)

    # -- one writer at a time; an event and what it changes are saved together or not at all
    @staticmethod
    def append(db, kind, body):
        last = db.execute("select seq, hash from events order by seq desc limit 1").fetchone()
        seq, prev = (last[0] + 1, last[1]) if last else (1, "")
        at, text = stamp(now()), json.dumps(body, ensure_ascii=False, sort_keys=True)
        db.execute("insert into events values(?,?,?,?,?,?)", (seq, at, kind, text, prev, hashlib.sha256(f"{prev}|{seq}|{at}|{kind}|{text}".encode()).hexdigest()))
        apply(db, kind, body, at)

    def change(self, work):
        self.db.execute("begin immediate")
        try:
            answer = work()
            self.db.execute("commit")
            return answer
        except BaseException:
            self.db.execute("rollback")
            raise

    def add(self, kind, body):
        need(not SECRET.search(json.dumps(body, ensure_ascii=False)), "this looks like a password, token or cookie: nothing was saved")
        self.append(self.db, kind, body)

    def one(self, query, *args):
        return self.db.execute(query, args).fetchone()

    def all(self, query, *args):
        return self.db.execute(query, args).fetchall()

    def cell(self, name):
        need(name in self.cells, f"no such cell: {name}")
        return self.cells[name], self.plan["assertions"][self.cells[name]["assertion"]]

    def close(self):
        self.db.close()

    def held(self, step, who):
        row = self.one("select * from claims where step=?", step)
        need(row and row["who"] == who and when(row["until"]) > now(), f"{who} does not hold {step}: claim it first")


def apply(db, kind, b, at):
    """The only place that changes a table."""
    if kind == "init":
        db.executemany("insert into cells values(?, 'NOT_RUN', 0, 0, null)", [(c,) for c in b["cells"]])
    elif kind == "prereq":
        db.execute("insert or replace into prereqs values(?,?,?)", (b["key"], b["state"], b["note"]))
        if b["state"] == "open":  # what waited only for this can be tried again
            db.execute("update cells set status='NOT_RUN', reason=null where status='BLOCKED' and json_extract(reason,'$.need')=?", (b["key"],))
    elif kind == "claim":
        db.execute("insert or replace into claims values(?,?,?,?)", (b["step"], b["who"], b["until"], json.dumps(b["locks"])))
    elif kind == "seen":
        db.executemany("insert or ignore into seen values(?,?,?)", [(b["kind"], n, b["client"]) for n in b["names"]])
    elif kind == "release":
        db.execute("delete from claims where step=?", (b["step"],))
    elif kind == "record":
        db.execute("insert into batches values(?)", (b["id"],))
        for r in b["results"]:
            db.execute("insert into attempts(cell,outcome,level,batch,body) values(?,?,?,?,?)", (r["cell"], r["outcome"], r["level"], b["id"], json.dumps({**r, "scope": b["scope"], "client": b["client"], "client_version": b["client_version"], "actor": b["actor"], "started": b["started"], "ended": b["ended"]}, ensure_ascii=False, sort_keys=True)))
            # a later PASS never hides an earlier FAIL: failed stays set for this candidate
            db.execute("update cells set status=?, attempts=attempts+1, failed=max(failed,?), reason=null where cell=?", (r["outcome"], int(r["outcome"] == "FAIL"), r["cell"]))
            for e in r["evidence"]:
                db.execute("insert or ignore into evidence values(?,?,?,?,?,?)", (e["sha256"], r["cell"], b["client"], r["engine"], e["what"], e["bytes"]))
        db.executemany("insert into times values(?,?,?)", [(b["step"], k, v) for k, v in b["minutes"].items()])
    elif kind == "block":
        for name in b["cells"]:
            db.execute("update cells set status='BLOCKED', reason=? where cell=?", (json.dumps({k: b[k] for k in ("why", "need", "tried")}, ensure_ascii=False, sort_keys=True), name))
    elif kind == "effect":
        db.execute("insert into effects values(?,?,?,?,'SENT',null)", (b["id"], b["cell"], b["object"], b["what"]))
    elif kind == "settle":
        db.execute("update effects set state=?, note=? where id=?", (b["state"], b["note"], b["id"]))
    elif kind == "own":
        db.execute("insert into owned values(?,?,?,'OPEN',null)", (b["id"], b["kind"], b["step"]))
    elif kind == "own_end":
        db.execute("update owned set state='ENDED', readback=? where id=?", (b["readback"], b["id"]))
    elif kind == "ended":
        db.execute("insert into ended values(?,?,?)", (b["id"], b["kind"], b["note"]))
    elif kind == "probe":
        db.execute("insert into probes values(?,?,?,?)", (b["id"], b["at"], b["result"], b["note"]))
        if b["result"] == "alive":
            db.execute("insert into findings values(?,?,'P0',?,'OPEN',null)", (f"ALIVE-{b['id']}-{b['at']}", None, f"{b['kind']} that was ended works again ({b['at']}): {b['note']}"))
    elif kind == "finding":
        db.execute("insert into findings values(?,?,?,?,'OPEN',null)", (b["id"], b["cell"], b["severity"], b["text"]))
    elif kind == "finding_close":
        db.execute("update findings set state='CLOSED', note=? where id=?", (b["note"], b["id"]))
    else:
        raise Refused(f"unknown event {kind}")


# ---------------------------------------------------------------- what may be recorded
def judge(led, batch, folder):
    """Checks one batch and copies its evidence. Raises before anything is written to the ledger. It runs inside the transaction that
    writes the batch: what it asks the ledger (evidence used elsewhere, effects, clean-up, ended access) cannot change in between."""
    need(led.db.in_transaction, "judge outside a transaction")
    for key in ("actor", "step", "client", "scope", "started", "ended", "results"):
        need(key in batch, f"missing: {key}")
    need(not SECRET.search(json.dumps(batch, ensure_ascii=False)), "this looks like a password, token or cookie: nothing was saved")
    step, client, scope = batch["step"], batch["client"], batch["scope"]
    need(step in led.plan["steps"], f"no such step: {step}")
    led.held(step, batch["actor"])
    need(when(batch["started"]) <= when(batch["ended"]) <= now() + timedelta(minutes=5), "the times do not fit")
    need(when(batch["started"]) >= when(led.run["started"]), "this was done before the run began: earlier results are not carried over")
    minutes = batch.get("minutes", {})
    need(set(minutes) <= set(STAGES) and all(isinstance(v, (int, float)) and 0 <= v < 5000 for v in minutes.values()), f"minutes: use {STAGES}")
    people = scope.get("people", [])
    need(people and all(p.get("alias") and p.get("role") in "MNAXZO" for p in people) and len({p["alias"] for p in people}) == len(people), "scope.people: each acting person once, with an alias and a role")
    works = scope.get("works", [])
    need(all(re.fullmatch(r"ws_[0-9a-f]{8}", w) for w in works) and len(set(works)) == len(works), "scope.works: the first eight characters of each Work, once (ws_1234abcd)")
    files, sources = [], {}
    for item in batch.get("evidence", []):
        path = Path(item["path"]).expanduser().resolve()
        need(path.is_file() and path.stat().st_size, f"no such evidence: {path.name}")
        need(not path.is_relative_to(ROOT), "evidence does not belong into the repository")
        raw = path.read_bytes()
        need(b"\0" in raw[:4096] or not SECRET.search(raw.decode("utf-8", "replace")), f"{path.name} looks as if it held a password, token or cookie")
        sha = hashlib.sha256(raw).hexdigest()
        sources[sha] = path
        files.append({"sha256": sha, "bytes": len(raw), "what": said(item.get("what"), 5, "evidence.what")})
    results, seen = [], set()
    need(batch["results"], "no results")
    for r in batch["results"]:
        cell, a = led.cell(r.get("cell")); name = cell["cell"]
        need(name not in seen, f"{name}: twice in one batch"); seen.add(name)
        need(a["step"] == step, f"{name} is not part of {step}")
        need(client == cell["client"] or cell["client"] == "ANY" and client in (*AI, "OPERATOR"), f"{name} is for {cell['client']}, not {client}")
        need(scope.get("target") in cell["target"].split("/"), f"{name} is for {cell['target']}, not {scope.get('target')}")
        outcome, level = r.get("outcome"), r.get("level")
        need(outcome in ("PASS", "FAIL", "PARTIAL"), f"{name}: outcome is PASS, FAIL or PARTIAL. A missing login, person or host is 'block'; not finished is no outcome")
        need(level in ("L1", "L2", "L3"), f"{name}: level is L1, L2 or L3")
        observed = said(r.get("observed"), 20, f"{name}: observed")
        need(observed != a["what"], f"{name}: that is the expected text, not what was seen")
        mine = [files[i] for i in r.get("evidence", []) if isinstance(i, int) and 0 <= i < len(files)]
        need(len(mine) == len(r.get("evidence", [])), f"{name}: evidence is a list of positions in the batch's evidence")
        if outcome == "PASS":
            need(level == cell["level"] or cell["level"] == "L2" and level == "L3", f"{name} asks for {cell['level']}. With {level} it is PARTIAL")
            need(level != "L3" or client != "TECH", f"{name}: a harness is not a user")
            need(mine, f"{name}: a PASS needs evidence")
            if a["kind"] == "MEA":
                need(isinstance(r.get("numbers"), dict) and r["numbers"] and all(isinstance(v, (int, float)) for v in r["numbers"].values()), f"{name}: a measurement needs numbers")
            else:
                said(r.get("readback"), 10, f"{name}: readback (how the result was seen a second way)")
            if client in AI and a["engine"] in ("BR", "NA", "RD") and level == "L3":
                need(works, f"{name}: which Work?")
            if client in AI and level == "L3":
                said(batch.get("client_version"), 3, f"{name}: client_version (application, version and platform)")
                for key in ("account", "tenant", "target_build", "starting_state") if {"AIO", "APAC"} & {scope["target"]} else ("starting_state",):
                    said(scope.get(key), 2, f"{name}: scope.{key}")
            if a["kind"] == "CLN":
                own = [x["state"] for x in led.all("select state from owned where step=?", step)]
                need(own and set(own) == {"ENDED"}, f"{name}: what {step} created was not noted, or is not ended")
            roles = set(a["roles"])
            need("W" not in roles or len(works) >= 2, f"{name}: needs two Works")
            need(roles - {"W", "P"} <= {p["role"] for p in people} or a["roles"] == "O", f"{name}: needs these roles at once: {a['roles']}")
            open_effects = led.all("select id from effects where cell=? and state in ('SENT','UNKNOWN')", name)
            need(not open_effects, f"{name}: outcome of {[e['id'] for e in open_effects]} is not known yet")
            for what, least in led.plan["at_least"].get(cell["assertion"], {}).items():
                have = {"people": len(people), "works": len(works), "effects": led.one("select count(*) from effects where cell=? and state='CONFIRMED'", name)[0]}.get(what, r.get("numbers", {}).get(what, scope.get(what, 0)))
                need(have >= least, f"{name}: needs at least {least} {what}, this shows {have}")
            for what, (how, limit) in led.plan["limits"].get(cell["assertion"], {}).items():
                got = r["numbers"].get(what)
                need(got is not None and got == got, f"{name}: {what} was not measured ({how} {limit} decides it)")
                need(got <= limit if how == "<=" else got >= limit, f"{name}: {what} is {got}, the limit is {how} {limit}. This is a FAIL and no PASS")
            missing = [n for n in cell["needs"] if (row := led.one("select state from prereqs where key=?", n)) is None and led.run["mode"] == "formal" or row and row[0] != "open"]
            need(not missing, f"{name}: {', '.join(missing)} is not there. Without it this was not done as asked")
            if led.run["mode"] == "formal":
                before = unmet(led, step)
                need(not before, f"{name}: {', '.join(before[:3])} has not passed, and this rests on it. It is PARTIAL")
            foreign = {e["sha256"] for e in mine if led.one("select 1 from evidence where sha=? and (client<>? or engine<>?)", e["sha256"], client, a["engine"])}
            need({e["sha256"] for e in mine} - foreign, f"{name}: its evidence was made with another client or engine and cannot stand alone")
            need(cell["assertion"] != "J10.02-b" or not led.one("select 1 from owned where state='OPEN'"), f"{name}: the run still owns open things")
            for at in led.plan["authority"]["cells"].get(cell["assertion"], []):
                for kind in led.plan["authority"]["kinds"]:
                    # Every single one that was ended, not only those somebody thought of trying.
                    rows = led.all("select e.id, p.result from ended e left join probes p on p.id=e.id and p.at=? where e.kind=?", at, kind)
                    left = [x["id"] for x in rows if x["result"] != "denied"]
                    need(rows and not left, f"{name}: {kind} was not tried and refused at {at}{': ' + ', '.join(left) if left else ''}")
        if outcome == "FAIL":
            need(led.one("select 1 from findings where cell=?", name) or r.get("finding"), f"{name}: a FAIL needs a finding (finding add, or 'finding' in the result)")
        results.append({**{k: r[k] for k in ("readback", "numbers", "finding", "reused_from") if k in r}, "cell": name, "outcome": outcome, "level": level, "observed": observed, "engine": a["engine"], "evidence": mine})
    for sha, path in sources.items():  # only once everything else holds
        target = folder / "evidence" / sha
        if not target.exists():
            part = target.with_name(f"{sha}.{os.getpid()}.part"); shutil.copyfile(path, part); os.chmod(part, 0o600)
            need(hashlib.sha256(part.read_bytes()).hexdigest() == sha, f"{path.name} changed while it was read"); os.replace(part, target)
    body = {"step": step, "client": client, "client_version": batch.get("client_version"), "actor": batch["actor"], "scope": scope, "started": batch["started"], "ended": batch["ended"], "minutes": minutes, "results": results}
    return {"id": planner.digest(body), **body}


def record(led, batch):
    def work():
        body = judge(led, batch, led.folder)
        if led.one("select 1 from batches where id=?", body["id"]):
            return "ALREADY_RECORDED"
        for r in body["results"]:
            if r.get("finding") and not led.one("select 1 from findings where id=?", f"F-{r['cell']}"):
                led.add("finding", {"id": f"F-{r['cell']}", "cell": r["cell"], "severity": r["finding"].get("severity", "P1"), "text": said(r["finding"].get("text"), 20, "finding.text")})
        led.add("record", body)
        return "RECORDED"
    return led.change(work)


def reuse(led, target, source, who, observed, readback):
    """One action can prove several assertions, when client, engine, target, people, Work and starting point are the same."""
    cell, a = led.cell(target); other, b = led.cell(source)
    row = led.one("select * from attempts where cell=? order by n desc limit 1", source)
    need(row and row["outcome"] == "PASS" and led.one("select status from cells where cell=?", source)[0] == "PASS", f"{source} is not a PASS of this run")
    old = json.loads(row["body"])
    need((a["engine"], cell["target"]) == (b["engine"], other["target"]), "different engine or target: do it again")
    batch = {"actor": who, "step": a["step"], "client": old["client"], "client_version": old["client_version"], "scope": old["scope"], "started": old["started"], "ended": old["ended"],
             "evidence": [{"path": str(led.folder / "evidence" / e["sha256"]), "what": e["what"]} for e in old["evidence"]],
             "results": [{"cell": target, "outcome": "PASS", "level": old["level"], "observed": observed, "readback": readback, "evidence": list(range(len(old["evidence"]))), "reused_from": source, **({"numbers": old["numbers"]} if "numbers" in old else {})}]}
    return record(led, batch)


# ---------------------------------------------------------------- what is left
def conflicts(led, step, who):
    wanted = led.plan["steps"][step]["locks"]
    for row in led.all("select * from claims where step<>?", step):
        if when(row["until"]) > now():
            for h in json.loads(row["locks"]):
                for w in wanted:
                    if h.split(":")[0] == w.split(":")[0] and "X" in (h[-1], w[-1]):
                        yield f"{w.split(':')[0]} is held by {row['who']} for {row['step']} until {row['until']}"


def unmet(led, step):
    """The required cells of the steps before this one that could have been done and have not passed."""
    opened = {r["key"] for r in led.all("select key from prereqs where state='open'")}
    state = {r["cell"]: r["status"] for r in led.all("select cell, status from cells")}
    before = set(led.plan["steps"][step]["after"])
    return [c["cell"] for c in led.plan["cells"] if c["mandatory"] and led.plan["assertions"][c["assertion"]]["step"] in before and set(c["needs"]) <= opened and state[c["cell"]] != "PASS"]


def claim(led, step, who, minutes, despite=None):
    need(step in led.plan["steps"], f"no such step: {step}")
    need(1 <= minutes <= 1500, "1 to 1500 minutes")
    def work():
        row = led.one("select * from claims where step=?", step)
        need(not row or row["who"] == who or when(row["until"]) <= now(), f"{step} is held by {row['who'] if row else ''}")
        clash = list(conflicts(led, step, who))
        need(not clash, "; ".join(clash))
        before = unmet(led, step) if led.run["mode"] == "formal" else []
        need(not before or despite, f"{step} rests on {', '.join(before[:5])}, which has not passed")
        led.add("claim", {"step": step, "who": who, "until": stamp(now() + timedelta(minutes=minutes)), "locks": led.plan["steps"][step]["locks"], **({"despite": said(despite, 10, "--despite"), "unmet": before} if before else {})})
    led.change(work)


def ready(led, client=None):
    closed = {r["key"]: r["note"] for r in led.all("select * from prereqs where state='closed'")}
    opened = {r["key"] for r in led.all("select * from prereqs where state='open'")}
    state = {r["cell"]: r["status"] for r in led.all("select cell, status from cells")}
    by_step = {}
    for c in led.plan["cells"]:
        if c["mandatory"]:
            by_step.setdefault(led.plan["assertions"][c["assertion"]]["step"], []).append(c)
    go, wait = [], []
    for step, cells in by_step.items():
        left = [c for c in cells if state[c["cell"]] in ("NOT_RUN", "PARTIAL") and (not client or c["client"] in (client, "ANY", "PERSON", "OPERATOR", "TECH"))]
        if not left:
            continue
        able = [c for c in left if set(c["needs"]) <= opened]
        lacking = sorted({n for c in left for n in c["needs"]} - opened)
        before = [s for s in led.plan["steps"][step]["after"] if any(state[c["cell"]] != "PASS" and (not client or c["client"] in (client, "ANY", "PERSON", "OPERATOR")) and set(c["needs"]) <= opened for c in by_step.get(s, []))]
        busy = list(conflicts(led, step, None))
        row = {"step": step, "cells": len(able), "goal": led.plan["steps"][step]["goal"]}
        if able and not before and not busy:
            go.append({**row, "not_yet": lacking})
        else:
            wait.append({**row, "cells": len(left), "after": before, "needs": {n: closed.get(n, "not stated yet") for n in lacking}, "locks": busy})
    return go, wait


def gate_states(led):
    state = {r["cell"]: (r["status"], r["failed"]) for r in led.all("select * from cells")}
    of = {}
    for c in led.plan["cells"]:
        of.setdefault(c["assertion"], []).append(c)
    out = {}
    for gate, info in led.plan["gates"].items():
        got = [state[c["cell"]] for a in info["assertions"] for c in of.get(a, []) if c["mandatory"]]
        kinds = {s for s, _ in got}
        if gate in led.plan["open_gates"]:
            out[gate] = led.plan["open_gates"][gate].split(":")[0]
        elif not got:
            out[gate] = "LATER"
        elif "FAIL" in kinds:
            out[gate] = "FAIL"
        elif kinds == {"PASS"}:
            out[gate] = "PARTIAL" if any(f for _, f in got) else "PASS"
        elif "BLOCKED" in kinds:
            out[gate] = "BLOCKED"
        elif kinds == {"NOT_RUN"}:
            out[gate] = "NOT_RUN"
        else:
            out[gate] = "PARTIAL"
    return out


def surface_states(led):
    """Three facts for everything that is offered: declared in the source, seen enabled by a real client of this run, and proven by every required cell."""
    state = {r["cell"]: r["status"] == "PASS" and not r["failed"] for r in led.all("select * from cells")}
    of = {}
    for c in led.plan["cells"]:
        if c["mandatory"]:
            of.setdefault(c["assertion"], []).append(state[c["cell"]])
    seen = {(r["kind"], r["name"]) for r in led.all("select kind, name from seen")}
    asked = {r["kind"] for r in led.all("select distinct kind from seen")}
    out = {}
    for kind, items in led.plan["routes"].items():
        if kind == "configuration_keys":
            continue
        for name, refs in items.items():
            cells = [ok for ref in refs.split() for ok in of.get(ref, [])]
            out.setdefault(kind, {})[name] = {"enabled": (kind, name) in seen if kind in asked else None, "proven": bool(cells) and all(cells)}
    return out


def share(values):
    values = list(values)
    return round(100 * sum(map(bool, values)) / len(values), 2) if values else 0.0


def tally(values):
    out = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return dict(sorted(out.items()))


def summary(led):
    rows = {r["cell"]: r for r in led.all("select * from cells")}
    must = [c for c in led.plan["cells"] if c["mandatory"]]
    open_ = {"effects": [dict(r) for r in led.all("select id, cell, object, state from effects where state in ('SENT','UNKNOWN')")], "owned": [dict(r) for r in led.all("select id, kind, step from owned where state='OPEN'")],
             "findings": [dict(r) for r in led.all("select id, cell, severity, text from findings where state='OPEN'")], "claims": [dict(r) for r in led.all("select step, who, until from claims")]}
    return {"run": {k: led.run[k] for k in ("run_id", "mode", "candidate", "served", "runtime", "started")}, "mandatory_cells": len(must), "cells": tally(rows[c["cell"]]["status"] for c in must),
            "passed_after_a_failure": [n for n, r in rows.items() if r["status"] == "PASS" and r["failed"]], "gates": tally(gate_states(led).values()), "surface": {k: {"declared": len(v), "enabled": sum(x["enabled"] is True for x in v.values()) if any(x["enabled"] is not None for x in v.values()) else "NOT_SEEN", "proven": sum(x["proven"] for x in v.values())} for k, v in surface_states(led).items()}, "open": open_,
            "complete": all(rows[c["cell"]]["status"] == "PASS" and not rows[c["cell"]]["failed"] for c in must) and not any(open_[k] for k in ("effects", "owned", "findings"))}


def verify(led):
    problems, prev = [], ""
    twin = sqlite3.connect(":memory:", isolation_level=None); twin.row_factory = sqlite3.Row; twin.executescript(TABLES)
    for i, e in enumerate(led.all("select * from events order by seq"), 1):
        if e["seq"] != i or e["prev"] != prev or e["hash"] != hashlib.sha256(f"{prev}|{e['seq']}|{e['at']}|{e['kind']}|{e['body']}".encode()).hexdigest():
            problems.append(f"event {e['seq']} was changed, removed or put in"); break
        apply(twin, e["kind"], json.loads(e["body"]), e["at"]); prev = e["hash"]
    if not problems:
        for table in re.findall(r"create table (\w+)", TABLES):
            if sorted(map(repr, map(tuple, led.all(f"select * from {table}")))) != sorted(map(repr, map(tuple, twin.execute(f"select * from {table}")))):
                problems.append(f"table {table} does not say what the events say")
    twin.close()
    for r in led.all("select distinct sha from evidence"):
        path = led.folder / "evidence" / r["sha"]
        if not path.is_file():
            problems.append(f"evidence missing: {r['sha'][:12]}")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != r["sha"]:
            problems.append(f"evidence changed: {r['sha'][:12]}")
    return problems


def export(led, gate, acted, surface):
    """The summary in the form of the Engineering System schema. It is derived, never typed in, and says PASS only when everything is."""
    wanted = r"(U\d\d|NR-T\d\d)" if gate == "FULL_USER_E2E" else r"(S\d\d|RDP-FR-\d\d)"
    states = {g: s for g, s in gate_states(led).items() if re.fullmatch(wanted, g)}
    info, problems, total = summary(led), verify(led), len(states)
    count = lambda *names: sum(s in names for s in states.values())
    passed = count("PASS")
    # Four different questions. One gate that passed says nothing about the rest of the product.
    must = [c for c in led.plan["cells"] if c["mandatory"]]
    held = {r["cell"]: r["status"] == "PASS" and not r["failed"] for r in led.all("select * from cells")}
    steps = {}
    for c in must:
        steps.setdefault(led.plan["assertions"][c["assertion"]]["step"], []).append(held[c["cell"]])
    cover = {"capability_coverage_pct": share(s == "PASS" for s in gate_states(led).values()), "public_surface_coverage_pct": share(x["proven"] for v in surface_states(led).values() for x in v.values()),
             "use_case_coverage_pct": share(all(v) for v in steps.values()), "real_effect_coverage_pct": share(held[c["cell"]] for c in must if "effects" in led.plan["at_least"].get(c["assertion"], {}))}
    clean = not info["open"]["owned"] and not info["open"]["effects"]
    contract = "docs/FULL_USER_E2E.md" if gate == "FULL_USER_E2E" else "docs/SURFACE_RECONCILIATION.md"
    head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    committed = subprocess.run(["git", "-C", str(ROOT), "show", f"{led.run['candidate']}:{contract}"], capture_output=True).stdout
    # Who acted, and on what, is declared by whoever asks for this. It counts only beside what the run itself holds: the list of tools a
    # real client was shown.
    surface = bool(surface and led.one("select 1 from seen where kind='tools' and client in ('CHATGPT','CLAUDE')"))
    good = passed == total and led.run["mode"] == "formal" and clean and not info["open"]["findings"] and not problems and head == led.run["candidate"] and acted and surface
    return {"schema_version": 1, "gate": gate, "run_id": led.run["run_id"], "candidate_head": led.run["candidate"], "contract_path": contract, "contract_sha256": hashlib.sha256(committed).hexdigest(), "contract_dirty": (ROOT / contract).read_bytes() != committed,
            "final_status": "PASS" if good else "FAIL" if count("FAIL") else "BLOCKED" if count("BLOCKED", "GAP", "CONTRACT") else "PARTIAL", "head_unchanged": head == led.run["candidate"], "user_execution_mode": "AI_DIRECT", "executor": "EXECUTION_PROFILE", "runtime": led.run["runtime"],
            "final_auditor": "EXECUTION_PROFILE", "direct_persona_execution": acted, "actual_user_surface": surface, "scripted_user_substitution": False, "finding_accumulation_complete": count("NOT_RUN") == 0, "evidence_ledger_schema": "FAIL" if problems else "PASS",
            "summary_derived_from_ledger": True, "report_consistency": "FAIL" if problems else "PASS", "mandatory_total": total, "mandatory_pass": passed, "mandatory_fail": count("FAIL"), "mandatory_partial": count("PARTIAL", "NOT_RUN"), "mandatory_blocked": count("BLOCKED", "GAP", "CONTRACT"),
            "unresolved_blocking_findings": sum(f["severity"] in ("P0", "P1", "P2") for f in info["open"]["findings"]), **cover, "cleanup_status": "PASS" if clean else "FAIL",
            "notes": f"mode={led.run['mode']}; direct_persona_execution is declared by the executor; this gate is {total} of {len(led.plan['gates'])} gates, and {sum(held[c['cell']] for c in must)} of {len(must)} required cells of the whole plan have passed; " + "; ".join(f"{g}={s}" for g, s in states.items() if s != "PASS")}


def card(led, step, audience):
    meta = led.plan["steps"][step]
    if audience == "actor":  # nothing that gives the expected answer or the tool away
        lines = [meta["goal"], "", "화면과 안내에서 찾은 방법으로 일을 끝까지 하세요. 한 일, 본 것, 막힌 곳, 결과물을 적으세요.", "비밀번호와 인증번호는 사람이 로그인 화면에만 입력합니다. 이 일을 위해 만든 것만 바꾸고 지우세요."]
        frozen = re.match(r"docs/A4_E2E_REQUESTS.md (E2E-0\d)", meta["goal"])
        if frozen:  # the owner's own words, without the list of what is verified
            name = frozen.group(1); body = (ROOT / "docs/A4_E2E_REQUESTS.md").read_text(encoding="utf-8")
            part = body.split(f"## {name} ", 1)[1].split("\n## ", 1)[0].split("Key verification:")[0]
            lines[0] = part.lstrip("— ").strip()
        return "\n".join(lines)
    out = [f"{step}  after {meta['after']}  needs {meta['needs']}  locks {meta['locks']}  creates {meta['owns']}"]
    for c in led.plan["cells"]:
        a = led.plan["assertions"][c["assertion"]]
        if a["step"] == step:
            r = led.one("select * from cells where cell=?", c["cell"])
            out.append(f"[{r['status']}] {c['cell']}  {a['kind']} {c['level']} roles={a['roles']} gates={' '.join(a['gates'])}\n    {a['what']}")
    return "\n".join(out)


def times(led):
    stage = {r[0]: round(r[1], 1) for r in led.all("select stage, sum(minutes) from times group by stage")}
    done = {r["step"]: r["m"] for r in led.all("select step, sum(minutes) m from times group by step")
            if not led.one("select 1 from cells where status in ('NOT_RUN') and cell like ?", r["step"].replace(".", "-") + "-%")}
    model = planner.schedule(led.plan, measured=done); model.pop("rows", None)
    model["basis"] = f"{len(done)} steps measured in this run, the others assumed"
    return {"recorded_minutes_by_stage": stage, "finished_steps_minutes": done, "whole_run": model}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--run", default=os.environ.get("REACH_RUN"), help="folder of the run (or REACH_RUN)")
    s = p.add_subparsers(dest="cmd", required=True)
    def sub(name, *args):
        q = s.add_parser(name)
        for names, kw in args:
            q.add_argument(*names.split(), **kw)
        return q
    req = dict(required=True)
    sub("init", ("folder", {}), ("--candidate", req), ("--served", req), ("--runtime", req), ("--mode", dict(choices=["pilot", "formal"], default="pilot")), ("--id", {}))
    sub("prereq", ("key", {}), ("state", dict(choices=["open", "closed"])), ("--note", req))
    sub("next", ("--client", dict(choices=AI)))
    sub("claim", ("step", {}), ("--who", req), ("--minutes", dict(type=int, default=90)), ("--despite", {}))
    sub("release", ("step", {}), ("--who", req))
    sub("card", ("step", {}), ("--for", dict(dest="audience", choices=["actor", "auditor"], required=True)))
    sub("record", ("file", {}))
    sub("reuse", ("cell", {}), ("--from", dict(dest="source", required=True)), ("--who", req), ("--observed", req), ("--readback", req))
    sub("effect", ("act", dict(choices=["begin", "settle"])), ("id", {}), ("state", dict(nargs="?")), ("--cell", {}), ("--object", {}), ("--what", {}), ("--note", {}))
    sub("own", ("act", dict(choices=["add", "end"])), ("id", {}), ("--kind", {}), ("--step", {}), ("--readback", {}))
    sub("ended", ("act", dict(choices=["add", "probe"])), ("id", {}), ("at", dict(nargs="?")), ("result", dict(nargs="?")), ("--kind", {}), ("--note", req))
    sub("block", ("cells", dict(nargs="+")), ("--why", dict(choices=WHY, required=True)), ("--need", req), ("--tried", req))
    sub("finding", ("act", dict(choices=["add", "close"])), ("id", {}), ("--cell", {}), ("--severity", dict(choices=["P0", "P1", "P2", "P3"])), ("--text", {}), ("--note", {}))
    sub("seen", ("kind", {}), ("file", {}), ("--client", dict(choices=[*AI, "PERSON", "OPERATOR"], required=True)))
    sub("status", ("--left", dict(action="store_true")), ("--json", dict(action="store_true")))
    for name in ("resume", "verify", "time"):
        sub(name)
    sub("export", ("--gate", dict(choices=["FULL_USER_E2E", "SURFACE_RECONCILIATION"], required=True)), ("--acted-directly", dict(action="store_true")), ("--real-surface", dict(action="store_true")))
    a = p.parse_args(argv)
    led = None
    try:
        if a.cmd == "init":
            need(all(re.fullmatch(r"[0-9a-f]{40}", x) for x in (a.candidate, a.served)), "candidate and served are full 40-character commits")
            plan = planner.build()
            profile = re.search(r"^\s+primary:\s*(\S+)", (ROOT / ".engineering/execution-profile.yaml").read_text(), re.M).group(1)
            head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
            dirty = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain"], capture_output=True, text=True).stdout.strip()
            if a.mode == "formal":
                need(a.candidate == a.served, "a formal run needs the candidate to be what is served")
                need(head == a.candidate and not dirty, "a formal run needs the plan and both gate contracts to be part of the candidate, unchanged")
                need(a.runtime == profile, f"the execution profile makes {profile} the acting runtime and auditor of a formal gate, not {a.runtime}")
            led = Ledger.create(a.folder, {"run_id": a.id or f"REACH-{a.candidate[:7]}-{now():%Y%m%dT%H%M%SZ}", "mode": a.mode, "candidate": a.candidate, "served": a.served, "runtime": a.runtime, "plan_commit": head, "plan_dirty": bool(dirty), "started": stamp(now())}, plan)
            print("RUN", led.run["run_id"], led.run["mode"], "cells", len(led.cells)); return 0
        need(a.run, "which run? --run DIR or REACH_RUN")
        led = Ledger(a.run)
        return command(led, a)
    except (Refused, planner.PlanError) as error:
        print(f"REFUSED: {error}"); return 1
    finally:
        if led:
            led.close()


def command(led, a):
    done = "OK"
    if a.cmd == "prereq":
        need(a.key in led.plan["prerequisites"], f"known: {' '.join(led.plan['prerequisites'])}")
        need(a.key != "SERVED" or a.state != "open" or led.run["served"][:12] in a.note, f"say what the server itself says it runs: it has to be {led.run['served'][:12]}")
        led.change(lambda: led.add("prereq", {"key": a.key, "state": a.state, "note": said(a.note, 5, "note")}))
    elif a.cmd == "next":
        go, wait = ready(led, a.client); done = json.dumps({"can_start": go, "waiting": wait}, indent=1, ensure_ascii=False)
    elif a.cmd == "claim":
        claim(led, a.step, a.who, a.minutes, a.despite)
    elif a.cmd == "release":
        led.held(a.step, a.who); led.change(lambda: led.add("release", {"step": a.step}))
    elif a.cmd == "card":
        need(a.step in led.plan["steps"], "no such step"); done = card(led, a.step, a.audience)
    elif a.cmd == "record":
        done = record(led, json.loads(sys.stdin.read() if a.file == "-" else Path(a.file).read_text(encoding="utf-8")))
    elif a.cmd == "reuse":
        done = reuse(led, a.cell, a.source, a.who, a.observed, a.readback)
    elif a.cmd == "effect" and a.act == "begin":
        led.cell(a.cell); need(a.object, "--object: what is changed (site, tenant, object)")
        def begin():
            need(not led.one("select 1 from effects where id=?", a.id), "this request ID was used")
            busy = led.one("select id, state from effects where object=? and state in ('SENT','UNKNOWN')", a.object)
            need(not busy, f"{busy['id'] if busy else ''} on the same object is not settled: find out what became of it, do not send again")
            led.add("effect", {"id": a.id, "cell": a.cell, "object": a.object, "what": said(a.what, 10, "what")})
        led.change(begin)
    elif a.cmd == "effect":
        def settle():
            row = led.one("select * from effects where id=?", a.id); need(row, "no such request")
            need(a.state in EFFECT.get(row["state"], ()), f"{row['state']} can become {EFFECT.get(row['state'], 'nothing else')}")
            led.add("settle", {"id": a.id, "state": a.state, "note": said(a.note, 10, "note")})
        led.change(settle)
    elif a.cmd == "own" and a.act == "add":
        need(a.kind and a.step in led.plan["steps"], "--kind and --step")
        led.change(lambda: (need(not led.one("select 1 from owned where id=?", a.id), "already noted"), led.add("own", {"id": a.id, "kind": a.kind, "step": a.step})))
    elif a.cmd == "own":
        led.change(lambda: (need(led.one("select 1 from owned where id=? and state='OPEN'", a.id), "not open"), led.add("own_end", {"id": a.id, "readback": said(a.readback, 10, "readback")})))
    elif a.cmd == "ended" and a.act == "add":
        need(a.kind in led.plan["authority"]["kinds"], f"--kind: {led.plan['authority']['kinds']}")
        led.change(lambda: (need(not led.one("select 1 from ended where id=?", a.id), "already noted"), led.add("ended", {"id": a.id, "kind": a.kind, "note": said(a.note, 10, "note")})))
    elif a.cmd == "ended":
        phases = {x for v in led.plan["authority"]["cells"].values() for x in v}
        def probe():
            row = led.one("select * from ended where id=?", a.id); need(row, "note first that it was ended")
            need(a.at in phases and a.result in ("denied", "alive"), f"ended probe ID {'|'.join(sorted(phases))} denied|alive")
            need(not led.one("select 1 from probes where id=? and at=?", a.id, a.at), "already tried at that point")
            led.add("probe", {"id": a.id, "kind": row["kind"], "at": a.at, "result": a.result, "note": said(a.note, 10, "note")})
        led.change(probe)
    elif a.cmd == "block":
        def block():
            for name in a.cells:
                cell, _ = led.cell(name); need(a.need in cell["needs"], f"{name} does not need {a.need}; it needs {cell['needs']}")
                need(led.one("select status from cells where cell=?", name)[0] in ("NOT_RUN", "PARTIAL", "BLOCKED"), f"{name} has a result")
                state = led.one("select state from prereqs where key=?", a.need); need(not state or state[0] != "open", f"{a.need} is there")
            led.add("block", {"cells": a.cells, "why": a.why, "need": a.need, "tried": said(a.tried, 20, "tried (what was really attempted and what came back)")})
        led.change(block)
    elif a.cmd == "finding" and a.act == "add":
        need(a.severity, "--severity"); a.cell and led.cell(a.cell)
        led.change(lambda: (need(not led.one("select 1 from findings where id=?", a.id), "already noted"), led.add("finding", {"id": a.id, "cell": a.cell, "severity": a.severity, "text": said(a.text, 20, "text")})))
    elif a.cmd == "finding":
        led.change(lambda: (need(led.one("select 1 from findings where id=? and state='OPEN'", a.id), "not open"), led.add("finding_close", {"id": a.id, "note": said(a.note, 20, "note")})))
    elif a.cmd == "seen":
        names = json.loads(Path(a.file).read_text(encoding="utf-8"))
        need(isinstance(names, list) and names and all(isinstance(n, str) for n in names), "a list of the names the client was shown")
        unknown = sorted(set(names) - set(led.plan["routes"].get(a.kind, {})))
        need(a.kind in led.plan["routes"], f"kinds are {sorted(led.plan['routes'])}")
        need(not unknown, f"shown to the client and in no plan: {unknown}")
        led.change(lambda: led.add("seen", {"kind": a.kind, "client": a.client, "names": sorted(set(names))}))
        done = f"{len(set(names))} of {len(led.plan['routes'][a.kind])} {a.kind} seen by {a.client}"
    elif a.cmd == "status":
        info = summary(led)
        if a.left:
            info["left"] = {r["cell"]: r["status"] + (" " + r["reason"] if r["reason"] else "") for r in led.all("select * from cells") if r["status"] != "PASS" and led.cells[r["cell"]]["mandatory"]}
            info["gates_not_passed"] = {g: v for g, v in gate_states(led).items() if v != "PASS"}
        done = json.dumps(info, indent=None if a.json else 1, ensure_ascii=False)
    elif a.cmd == "resume":
        def sweep():
            gone = [dict(r) for r in led.all("select step, who from claims") if when(led.one("select until from claims where step=?", r["step"])[0]) <= now()]
            for r in gone:
                led.add("release", {"step": r["step"]})
            return gone
        freed = led.change(sweep); info = summary(led)
        done = json.dumps({"claims_that_ran_out": freed, "first_find_out_never_send_again": info["open"]["effects"], "still_owned": info["open"]["owned"], "claims": info["open"]["claims"], "problems": verify(led), "can_start": [x["step"] for x in ready(led)[0]]}, indent=1, ensure_ascii=False)
    elif a.cmd == "verify":
        problems = verify(led); print("LEDGER=" + ("BROKEN" if problems else "SOUND")); [print(" ", x) for x in problems]; return 2 if problems else 0
    elif a.cmd == "time":
        done = json.dumps(times(led), indent=1, ensure_ascii=False)
    elif a.cmd == "export":
        done = json.dumps(export(led, a.gate, a.acted_directly, a.real_surface), indent=1, ensure_ascii=False)
    print(done); return 0


if __name__ == "__main__":
    raise SystemExit(main())
