#!/usr/bin/env python3
"""The run ledger has to refuse results that do not prove what they claim, and to survive interruption. No host is contacted."""
import contextlib
import io
import json
import multiprocessing
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import reach_user_journey_plan as planner
import reach_user_journey_run as run

CANDIDATE, SERVED = "a" * 40, "b" * 40


def call(folder, *args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = run.main(["--run", str(folder), *args])
    return code, out.getvalue()


def worker(folder, batch, n, queue):
    led = run.Ledger(folder)
    batch = json.loads(json.dumps(batch)); batch["results"][0]["observed"] += f" (try {n})"
    try:
        queue.put(run.record(led, batch))
    except Exception as error:
        queue.put(repr(error))
    led.close()


class Run(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plan = planner.build()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name).resolve(); self.dir = self.base / "run"
        started = run.stamp(run.now() - timedelta(hours=2))
        self.led = run.Ledger.create(self.dir, {"run_id": "T", "mode": "pilot", "candidate": CANDIDATE, "served": SERVED, "runtime": "CLAUDE_CHAT", "plan_commit": CANDIDATE, "plan_dirty": False, "started": started}, self.plan)
        self.addCleanup(self.led.close)
        self.proof = self.base / "proof.png"; self.proof.write_bytes(b"\x89PNG\0" + os.urandom(64))

    def ok(self, *args):
        code, text = call(self.dir, *args); self.assertEqual(code, 0, text); return text

    def no(self, why, *args):
        code, text = call(self.dir, *args); self.assertEqual(code, 1, text); self.assertIn(why, text)

    def batch(self, cell="J05-01-A_CLAUDE_APAC", **over):
        c = self.led.cells[cell]; a = self.plan["assertions"][c["assertion"]]
        result = {"cell": cell, "outcome": "PASS", "level": "L3", "observed": "Case with three Alerts, the same three in the UI list", "readback": "UI list of the same Case", "evidence": [0]}
        result.update(over.pop("result", {}))
        b = {"actor": "claude", "step": a["step"], "client": c["client"] if c["client"] != "ANY" else "CLAUDE", "scope": {"target": c["target"].split("/")[0], "people": [{"alias": "m1", "role": "M"}], "works": ["ws_0123abcd"]}, "client_version": "app 1.0 web",
             "started": run.stamp(run.now() - timedelta(minutes=10)), "ended": run.stamp(run.now()), "minutes": {"act": 6, "human": 1}, "evidence": [{"path": str(self.proof), "what": "UI list"}], "results": [result]}
        b.update(over)
        b["scope"] = {"account": "a1", "tenant": "rick-test", "target_build": "7.x", "starting_state": "signed in", **b["scope"]}
        return b

    def put(self, b, claim=True):
        if claim:
            run.claim(self.led, b["step"], b["actor"], 30)
        return run.record(self.led, b)

    def bad(self, why, b):
        before = self.led.one("select count(*) from events")[0]
        with self.assertRaisesRegex(run.Refused, why):
            self.put(b)
        self.led.change(lambda: self.led.add("release", {"step": b["step"]}))
        self.assertEqual(self.led.one("select count(*) from attempts")[0], 0)
        self.assertLessEqual(self.led.one("select count(*) from events")[0] - before, 2)  # the claim and its return only

    def status(self, cell):
        return self.led.one("select status from cells where cell=?", cell)[0]

    # -- a claim of success has to prove itself
    def test_a_good_result_is_kept(self):
        self.assertEqual(self.put(self.batch()), "RECORDED")
        self.assertEqual(self.status("J05-01-A_CLAUDE_APAC"), "PASS")
        self.assertEqual(run.verify(self.led), [])

    def test_false_passes_are_refused(self):
        self.bad("needs evidence", self.batch(result={"evidence": []}))
        self.bad("With L2 it is PARTIAL", self.batch(result={"level": "L2"}))
        self.bad("readback", self.batch(result={"readback": ""}))
        self.bad("expected text", self.batch(result={"observed": self.plan["assertions"]["J05.01-a"]["what"]}))
        self.bad("is for CLAUDE, not CHATGPT", self.batch(client="CHATGPT"))
        self.bad("is for APAC, not AIO", self.batch(scope={"target": "AIO", "people": [{"alias": "m1", "role": "M"}], "works": ["ws_0123abcd"]}))
        self.bad("which Work", self.batch(scope={"target": "APAC", "people": [{"alias": "m1", "role": "M"}]}))
        self.bad("not finished is no outcome", self.batch(result={"outcome": "IN_PROGRESS"}))
        self.bad("client_version", self.batch(client_version=""))
        self.bad("scope.tenant", self.batch(scope={"target": "APAC", "tenant": "", "people": [{"alias": "m1", "role": "M"}], "works": ["ws_0123abcd"]}))
        self.bad("before the run began", self.batch(started="2026-12-01T00:00:00Z"))

    def test_roles_works_and_numbers_of_people_cannot_be_stood_in_for(self):
        self.bad("needs two Works", self.batch("J08-03-B_CLAUDE_APAC"))
        self.bad("needs these roles", self.batch("J08-01-C_PERSON_DEV", client="PERSON"))
        five = {"target": "WIN", "people": [{"alias": f"m{i}", "role": "M" if i else "N"} for i in range(5)], "works": ["ws_0123abcd"]}
        self.bad("at least 10 people, this shows 5", self.batch("J09-08-A_CLAUDE_WIN", scope=five, result={"numbers": {"p95_ms": 900}}))
        self.bad("a measurement needs numbers", self.batch("J05-06-A_CLAUDE_APAC"))
        two = {"target": "AIO", "people": [{"alias": "m1", "role": "M"}], "works": ["ws_0123abcd", "ws_0123abce"]}
        self.bad("at least 10 works, this shows 2", self.batch("J09-01-B_ANY_AIO", scope=two, result={"numbers": {"p95_ms": 1}}))

    def test_a_number_beyond_its_limit_is_no_pass(self):
        """A run with 900 ms against a limit of 500 ms used to be a PASS, because only the presence of a number was asked."""
        cell = "J02-03-F_TECH_FIX"
        fix = {"target": "FIX", "people": [{"alias": "m1", "role": "M"}], "works": ["ws_0123abcd"]}
        def one(numbers, outcome="PASS", **more):
            return self.batch(cell, client="TECH", scope=fix, result={"level": "L2", "outcome": outcome, "numbers": numbers, **more})
        self.bad("observe_p50_ms is 900, the limit is <= 500. This is a FAIL", one({"observe_p50_ms": 900}))
        self.bad("observe_p50_ms was not measured", one({"p95_ms": 10}))
        self.bad("observe_p50_ms was not measured", one({"observe_p50_ms": float("nan")}))
        self.put(one({"observe_p50_ms": 900}, "FAIL", finding={"severity": "P2", "text": "observe took 900 ms on the 6,000-node page"}))
        self.assertEqual(self.status(cell), "FAIL")

    def test_declared_enabled_and_proven_are_three_facts_and_one_gate_is_not_the_product(self):
        info = run.summary(self.led)["surface"]
        self.assertEqual(info["tools"], {"declared": len(self.plan["routes"]["tools"]), "enabled": "NOT_SEEN", "proven": 0})
        shown = Path(self.dir).parent / "shown.json"
        shown.write_text(json.dumps(["browser_navigate", "work_open"]))
        code, text = call(self.dir, "seen", "tools", str(shown), "--client", "CLAUDE"); self.assertEqual(code, 0, text)
        self.assertEqual(run.summary(self.led)["surface"]["tools"]["enabled"], 2)
        self.assertIsNone(run.surface_states(self.led)["operations"]["soc.alert.list"]["enabled"])
        shown.write_text(json.dumps(["a_tool_nobody_planned"]))
        code, text = call(self.dir, "seen", "tools", str(shown), "--client", "CLAUDE"); self.assertEqual(code, 1); self.assertIn("in no plan", text)
        self.assertEqual(run.verify(self.led), [])
        out = run.export(self.led, "FULL_USER_E2E", True, True)
        self.assertIn("required cells of the whole plan have passed", out["notes"])
        self.assertEqual([out[k] for k in ("capability_coverage_pct", "public_surface_coverage_pct", "use_case_coverage_pct", "real_effect_coverage_pct")], [0.0] * 4)

    def test_browser_proof_does_not_stand_in_for_native_api_nor_one_client_for_the_other(self):
        self.put(self.batch())
        chatgpt = self.batch("J05-01-A_CHATGPT_APAC")
        with self.assertRaisesRegex(run.Refused, "another client or engine"):
            self.put(chatgpt)
        with self.assertRaisesRegex(run.Refused, "different engine or target"):
            run.reuse(self.led, "J05-02-B_CLAUDE_APAC", "J05-01-A_CLAUDE_APAC", "claude", "seen in the browser list again", "second look")

    def test_one_action_can_prove_several_cells_of_the_same_kind(self):
        b = self.batch("J08-04-C_CLAUDE_AIO-OR-APAC", scope={"target": "AIO", "people": [{"alias": "m1", "role": "M"}], "works": ["ws_0123abcd", "ws_0123abce"]})
        self.put(b)
        self.assertEqual(run.reuse(self.led, "J08-04-D_CLAUDE_AIO-OR-APAC", "J08-04-C_CLAUDE_AIO-OR-APAC", "claude", "both Works listed as before after the reconnect", "work_list after reconnect"), "RECORDED")

    def test_a_batch_is_all_or_nothing(self):
        b = self.batch(); b["results"].append({**b["results"][0], "cell": "J05-01-B_ANY_AIO"})
        self.bad("is for AIO", b)
        self.assertEqual(self.status("J05-01-A_CLAUDE_APAC"), "NOT_RUN")

    # -- failures stay
    def test_a_failure_stays_visible_after_a_later_pass(self):
        with self.assertRaisesRegex(run.Refused, "needs a finding"):
            self.put(self.batch(result={"outcome": "FAIL"}))
        self.put(self.batch(result={"outcome": "FAIL", "finding": {"severity": "P1", "text": "one of three Alerts was missing"}}))
        self.put(self.batch(result={"observed": "second try: all three Alerts are there"}))
        info = run.summary(self.led)
        self.assertEqual(info["passed_after_a_failure"], ["J05-01-A_CLAUDE_APAC"])
        self.assertFalse(info["complete"]); self.assertEqual(len(info["open"]["findings"]), 1)
        self.assertEqual(self.led.one("select count(*) from attempts")[0], 2)
        for table in ("U02", "SOC-T01"):
            self.assertNotEqual(run.gate_states(self.led)[table], "PASS")

    def test_blocked_needs_a_real_reason_and_opens_again(self):
        cell = "J09-08-A_CLAUDE_WIN"
        self.no("does not need AIO", "block", cell, "--why", "LOGIN", "--need", "AIO", "--tried", "asked for ten people, three are there")
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            call(self.dir, "block", cell, "--why", "TIME", "--need", "MEMBERS10", "--tried", "the session ended before it was done")
        self.ok("block", cell, "--why", "PERSON", "--need", "MEMBERS10", "--tried", "roster read: three members, seven are missing")
        self.assertEqual(self.status(cell), "BLOCKED")
        self.ok("prereq", "MEMBERS10", "open", "--note", "seven people joined")
        self.assertEqual(self.status(cell), "NOT_RUN")
        self.no("is there", "block", cell, "--why", "PERSON", "--need", "MEMBERS10", "--tried", "roster read: three members, seven are missing")

    # -- effects, own things, ended access
    def test_an_unknown_effect_is_settled_and_never_repeated(self):
        cell = "J05-04-A_CLAUDE_APAC"
        self.bad("at least 1 effects, this shows 0", self.batch(cell))
        self.ok("effect", "begin", "req-1", "--cell", cell, "--object", "apac/case-9", "--what", "one comment on the approved Case")
        self.ok("effect", "settle", "req-1", "UNKNOWN", "--note", "the answer was OUTCOME_UNKNOWN")
        self.no("do not send again", "effect", "begin", "req-2", "--cell", cell, "--object", "apac/case-9", "--what", "the same comment again")
        with self.assertRaisesRegex(run.Refused, "is not known yet"):
            self.put(self.batch(cell))
        self.assertIn("req-1", self.ok("resume"))
        self.ok("effect", "settle", "req-1", "CONFIRMED", "--note", "read back once under the member's name")
        self.no("nothing else", "effect", "settle", "req-1", "REFUSED", "--note", "changed my mind about it")
        self.assertEqual(self.put(self.batch(cell)), "RECORDED")

    def test_cleanup_is_only_done_when_nothing_is_owned(self):
        self.ok("own", "add", "rule-1", "--kind", "ath", "--step", "J04.03")
        done = self.batch("J10-02-B_OPERATOR_DEV", client="OPERATOR", scope={"target": "DEV", "people": [{"alias": "op", "role": "O"}]})
        with self.assertRaisesRegex(run.Refused, "still owns open things"):
            self.put(done)
        self.ok("own", "end", "rule-1", "--readback", "not in the inventory and not in the UI")
        self.assertEqual(self.put(done), "RECORDED")

    def test_a_step_that_noted_nothing_has_cleaned_nothing(self):
        self.bad("was not noted", self.batch("J04-03-Z_ANY_DEV"))
        self.ok("own", "add", "rule-9", "--kind", "ath", "--step", "J04.03")
        self.bad("is not ended", self.batch("J04-03-Z_ANY_DEV"))

    def test_access_that_was_ended_has_to_stay_ended_for_every_kind(self):
        people = {"target": "DEV", "people": [{"alias": "gone", "role": "Z"}], "works": ["ws_0123abcd"]}
        restored = self.batch("J09-06-D_ANY_DEV", scope=people)
        kinds = self.plan["authority"]["kinds"]
        for kind in kinds[:-1]:
            self.ok("ended", "add", kind, "--kind", kind, "--note", "ended in the Portal")
            self.ok("ended", "probe", kind, "RESTORE", "denied", "--note", "refused after the restore")
        with self.assertRaisesRegex(run.Refused, f"{kinds[-1]} was not tried"):
            self.put(restored)
        self.ok("ended", "add", kinds[-1], "--kind", kinds[-1], "--note", "replaced in the roster")
        self.ok("ended", "probe", kinds[-1], "RESTORE", "alive", "--note", "the old one signs in again")
        with self.assertRaisesRegex(run.Refused, "was not tried and refused"):
            self.put(restored)
        self.assertEqual([f["severity"] for f in run.summary(self.led)["open"]["findings"]], ["P0"])

    def test_one_that_was_ended_and_not_tried_again_is_named(self):
        people = {"target": "DEV", "people": [{"alias": "gone", "role": "Z"}], "works": ["ws_0123abcd"]}
        kinds = self.plan["authority"]["kinds"]
        for kind in kinds:
            self.ok("ended", "add", kind, "--kind", kind, "--note", "ended in the Portal")
            self.ok("ended", "probe", kind, "RESTORE", "denied", "--note", "refused after the restore")
        self.ok("ended", "add", "second-one", "--kind", kinds[0], "--note", "another one of the same kind")
        with self.assertRaisesRegex(run.Refused, "second-one"):
            self.put(self.batch("J09-06-D_ANY_DEV", scope=people))
        self.ok("ended", "probe", "second-one", "RESTORE", "denied", "--note", "refused after the restore")
        self.assertEqual(self.put(self.batch("J09-06-D_ANY_DEV", scope=people)), "RECORDED")

    def test_a_formal_run_rests_on_what_came_before(self):
        self.led.run["mode"] = "formal"
        step = next(s for s, m in self.plan["steps"].items() if m["after"] and any(c["mandatory"] and not c["needs"] for c in self.led.plan["cells"] if self.plan["assertions"][c["assertion"]]["step"] in m["after"]))
        before = run.unmet(self.led, step)
        self.assertTrue(before)
        with self.assertRaisesRegex(run.Refused, "which has not passed"):
            run.claim(self.led, step, "one", 30)
        run.claim(self.led, step, "one", 30, "to see what else is broken meanwhile")
        self.assertEqual(json.loads(self.led.one("select body from events where kind='claim'")[0])["unmet"], before)
        for state, more in (("FAIL", before), ("PARTIAL", before), ("BLOCKED", before), ("PASS", [])):
            self.led.db.executemany("update cells set status=? where cell=?", [(state, c) for c in before])
            self.assertEqual(run.unmet(self.led, step), more, state)

    def test_a_pass_needs_what_the_cell_needs(self):
        self.ok("prereq", "APAC", "closed", "--note", "nobody is signed in there")
        self.bad("APAC is not there", self.batch())
        self.ok("prereq", "APAC", "open", "--note", "signed in again by the member")
        self.assertEqual(self.put(self.batch()), "RECORDED")

    def test_two_steps_at_once_cannot_both_stand_on_one_picture(self):
        """The second writer waits for the first and is judged by what the first one wrote."""
        browser, native = self.batch(), self.batch("J05-02-B_CLAUDE_APAC")
        for b in (browser, native):
            run.claim(self.led, b["step"], b["actor"], 30)
        queue = multiprocessing.Queue(); jobs = [multiprocessing.Process(target=worker, args=(self.dir, b, n, queue)) for n, b in enumerate((browser, native))]
        [j.start() for j in jobs]; got = sorted(queue.get(timeout=60) for _ in jobs); [j.join() for j in jobs]
        self.assertEqual(got[0], "RECORDED"); self.assertIn("another client or engine", got[1])

    # -- several workers, interruption, damage
    def test_locks_and_claims(self):
        run.claim(self.led, "J05.04", "one", 30)
        with self.assertRaisesRegex(run.Refused, "apac-tenant is held by one"):
            run.claim(self.led, "J04.02", "two", 30)
        with self.assertRaisesRegex(run.Refused, "is held by one"):
            run.claim(self.led, "J05.04", "two", 30)
        run.claim(self.led, "J05.01", "two", 30)
        with self.assertRaisesRegex(run.Refused, "does not hold"):
            self.put(self.batch(actor="three"), claim=False)
        with self.assertRaisesRegex(run.Refused, "dev-core is held"):
            run.claim(self.led, "J09.03", "two", 30)

    def test_a_claim_that_ran_out_is_given_back(self):
        self.led.change(lambda: self.led.add("claim", {"step": "J05.04", "who": "gone", "until": run.stamp(run.now() - timedelta(minutes=1)), "locks": ["apac-tenant:X"]}))
        self.assertIn("gone", self.ok("resume"))
        run.claim(self.led, "J04.02", "two", 30)

    def test_the_same_batch_twice_is_one_batch(self):
        b = self.batch(); self.put(b)
        self.assertEqual(run.record(self.led, b), "ALREADY_RECORDED")
        self.assertEqual(self.led.one("select count(*) from attempts")[0], 1)

    def test_many_writers_lose_nothing(self):
        run.claim(self.led, "J05.01", "claude", 30)
        queue = multiprocessing.Queue(); jobs = [multiprocessing.Process(target=worker, args=(self.dir, self.batch(), n, queue)) for n in range(12)]
        [j.start() for j in jobs]; got = [queue.get(timeout=60) for _ in jobs]; [j.join() for j in jobs]
        self.assertEqual(got, ["RECORDED"] * 12)
        self.assertEqual(self.led.one("select count(*) from attempts")[0], 12)
        self.assertEqual(run.verify(self.led), [])

    def test_a_killed_writer_leaves_a_sound_ledger(self):
        code = ("import sys,json,itertools; sys.path.insert(0,sys.argv[1]); import reach_user_journey_run as run\n"
                "led=run.Ledger(sys.argv[2])\nfor n in itertools.count():\n led.change(lambda: led.add('own',{'id':f'x{n}','kind':'work','step':'J05.01'}))\n if n==20: print('go',flush=True)\n")
        job = subprocess.Popen([sys.executable, "-B", "-c", code, str(ROOT / "tools"), str(self.dir)], stdout=subprocess.PIPE)
        job.stdout.readline(); time.sleep(0.2); job.send_signal(signal.SIGKILL); job.wait(); job.stdout.close()
        led = run.Ledger(self.dir); self.addCleanup(led.close)
        self.assertGreater(led.one("select count(*) from owned")[0], 20)
        self.assertEqual(run.verify(led), [])
        self.assertEqual(json.loads(self.ok("resume"))["problems"], [])

    def test_damage_is_found(self):
        self.put(self.batch())
        stored = next((self.dir / "evidence").iterdir()); raw = stored.read_bytes()
        stored.write_bytes(raw + b"x"); self.assertIn("evidence changed", run.verify(self.led)[0]); stored.write_bytes(raw)
        db = sqlite3.connect(self.dir / "run.sqlite"); self.addCleanup(db.close)
        db.execute("update cells set status='PASS' where cell='J09-08-A_CLAUDE_WIN'"); db.commit()
        self.assertIn("table cells does not say what the events say", run.verify(self.led)[0])
        db.execute("update cells set status='NOT_RUN' where cell='J09-08-A_CLAUDE_WIN'")
        db.execute("update events set body=replace(body,'three Alerts','four Alerts') where kind='record'"); db.commit(); db.close()
        self.assertIn("was changed", run.verify(self.led)[0]); self.assertEqual(call(self.dir, "verify")[0], 2)

    # -- what comes out
    def test_the_acting_person_gets_no_answers(self):
        for step in self.plan["steps"]:
            text = run.card(self.led, step, "actor")
            self.assertNotRegex(text, r"browser_|execute_operation|\bsoc\.(case|alert|analysis|original)|\bath\.|work_|[A-Z]+-T\d|\bU\d\d\b|Key verification", step)
        self.assertIn("Timeline", run.card(self.led, "J03.02", "actor"))
        self.assertIn("J05-04-A_CLAUDE_APAC", run.card(self.led, "J05.04", "auditor"))

    def test_a_pilot_never_becomes_a_gate_pass(self):
        self.led.db.execute("update cells set status='PASS'")
        got = run.export(self.led, "FULL_USER_E2E", True, True)
        self.assertNotEqual(got["final_status"], "PASS")
        self.assertIn("mode=pilot", got["notes"])

    def test_the_export_fits_the_schema_and_open_gates_stay_open(self):
        for gate in ("FULL_USER_E2E", "SURFACE_RECONCILIATION"):
            got = run.export(self.led, gate, False, False)
            self.assertEqual(got["mandatory_pass"], 0); self.assertNotEqual(got["final_status"], "PASS")
            self.assertEqual(got["mandatory_total"], sum(got["mandatory_" + k] for k in ("pass", "fail", "partial", "blocked")))
            try:
                from jsonschema import Draft202012Validator
            except ImportError:
                continue
            schema = json.loads((ROOT / "schemas/user-acceptance-evidence.schema.json").read_text())
            self.assertEqual([e.message for e in Draft202012Validator(schema).iter_errors(got)], [])
        self.led.db.execute("update cells set status='PASS'")
        states = run.gate_states(self.led)
        self.assertEqual((states["SOC-T05"], states["S03"], states["T09"], states["T13"]), ("GAP", "PASS", "PASS", "LATER"))

    def test_formal_runs_belong_to_the_profile_and_the_candidate(self):
        head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        for args, why in (((CANDIDATE, SERVED, "CHATGPT_CHAT"), "what is served"), ((CANDIDATE, CANDIDATE, "CHATGPT_CHAT"), "part of the candidate")):
            code, text = call(self.dir, "init", str(self.base / "f"), "--candidate", args[0], "--served", args[1], "--runtime", args[2], "--mode", "formal")
            self.assertEqual(code, 1); self.assertIn(why, text)
        dirty = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain"], capture_output=True, text=True).stdout.strip()
        if not dirty:
            code, text = call(self.dir, "init", str(self.base / "f"), "--candidate", head, "--served", head, "--runtime", "CLAUDE_CHAT", "--mode", "formal")
            self.assertEqual(code, 1); self.assertIn("execution profile", text)
        code, text = call(self.dir, "init", str(ROOT / "run-here"), "--candidate", CANDIDATE, "--served", SERVED, "--runtime", "CLAUDE_CHAT")
        self.assertEqual(code, 1); self.assertIn("outside the repository", text)

    def test_next_says_what_can_start_and_what_is_missing(self):
        go, wait = run.ready(self.led)
        self.assertEqual([x["step"] for x in go], ["J10.03"])
        self.assertIn("SERVED", next(x for x in wait if x["step"] == "J00.01")["needs"])
        self.no("has to be bbbbbbbbbbbb", "prereq", "SERVED", "open", "--note", "deployed and checked")
        self.ok("prereq", "SERVED", "open", "--note", f"the version page says {SERVED}")
        self.assertIn("J00.01", [x["step"] for x in run.ready(self.led)[0]])
        self.assertIn("J00.01", next(x for x in run.ready(self.led)[1] if x["step"] == "J00.02")["after"])

    def test_time_uses_what_was_measured(self):
        self.put(self.batch())
        got = json.loads(self.ok("time"))
        self.assertEqual(got["recorded_minutes_by_stage"], {"act": 6.0, "human": 1.0})
        self.assertEqual(got["whole_run"]["steps_measured"], 0)


if __name__ == "__main__":
    unittest.main()
