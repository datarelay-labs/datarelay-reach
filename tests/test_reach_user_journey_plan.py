#!/usr/bin/env python3
"""Static checks of the Reach user-journey plan: it has to refuse every silent gap. Never contacts a host."""
import copy
import json
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import reach_user_journey_plan as plan
import reach_user_journey_spec as spec


class Plan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p = plan.build()

    def refused(self, change, expected):
        """Builds with one source or authored text changed; the plan must name what is missing."""
        original = plan.text
        with mock.patch.object(plan, "text", lambda path: change(path, original(path))):
            with self.assertRaises(plan.PlanError) as caught:
                plan.build()
        self.assertIn(expected, str(caught.exception))

    def swap(self, path, old, new, expected):
        self.assertIn(old, plan.text(path))
        self.refused(lambda p, body: body.replace(old, new, 1) if p == path else body, expected)

    # -- the committed files
    def test_committed_files_are_what_the_sources_give(self):
        for path, content in plan.outputs(self.p):
            self.assertEqual(path.read_text(encoding="utf-8"), content, path.name)

    def test_every_original_gate_is_carried_by_assertions(self):
        gates = self.p["gates"]
        for prefix, n, width in (("U", 19, 2), ("S", 15, 2), ("FR-", 26, 2), ("API-FR-", 9, 2), ("RDP-FR-", 10, 2), ("PH-FR-", 6, 2), ("W", 13, 1), ("V", 8, 1), ("NR-T", 8, 2), ("SOC-T", 6, 2), ("API-T", 8, 2),
                                 ("PH-T", 7, 2), ("ARCH-", 15, 2), ("ID-", 9, 2), ("CALL-", 6, 2), ("AL-", 14, 2), ("T", 14, 2), ("RW-", 8, 2), ("E2E-", 3, 2), ("RESTART-", 2, 2)):
            for k in range(1, n + 1):
                self.assertTrue(gates[prefix + str(k).zfill(width)]["assertions"], prefix + str(k))
        self.assertEqual(len(gates), 212)

    def test_three_reports_are_whole_in_both_clients_and_by_browser(self):
        for n in (1, 2, 3):
            step = f"J03.0{n}"
            whole = {c["client"] for c in self.p["cells"] if c["assertion"] == step + "-a"}
            self.assertEqual(whole, {"CHATGPT", "CLAUDE"})
            self.assertTrue(all(a["engine"] == "BR" for a in self.p["assertions"].values() if a["step"] == step and a["kind"] != "CLN"))
        self.assertEqual({c["target"] for c in self.p["cells"] if c["assertion"].startswith(("J03.02", "J03.03")) and c["client"] in ("CHATGPT", "CLAUDE")}, {"AIO"})

    def test_client_verification_runs_in_each_client(self):
        for v in ("V1", "V2", "V3", "V4", "V5", "V6", "V8"):
            clients = {c["client"] for c in self.p["cells"] if v in self.p["assertions"][c["assertion"]]["gates"]}
            self.assertLessEqual({"CHATGPT", "CLAUDE"}, clients, v)

    def test_a_harness_or_fixture_never_counts_as_a_user(self):
        for c in self.p["cells"]:
            if c["target"] == "FIX":
                self.assertEqual(c["level"], "L2", c["cell"])

    def test_gates_that_need_a_live_witness_have_one(self):
        live = {g for c in self.p["cells"] if c["level"] == "L3" and c["mandatory"] for g in self.p["assertions"][c["assertion"]]["gates"]}
        for gate in [g for g in self.p["gates"] if re.match(r"(U|S|V|W)\d|NR-T|RW-|PH-T0[1-6]|E2E-|SOC-T", g)]:
            if gate not in ("W13", "NR-T08"):
                self.assertIn(gate, live, gate)

    def test_what_is_not_served_is_said_so(self):
        surface = self.p["surface"]
        self.assertEqual(len(surface["profiles"]), 4)
        self.assertEqual(len(surface["profiles"]["desktop_with_native_preview"]), 35)
        self.assertNotIn("search_operations", surface["tools"])
        self.assertIn("native_search_events", surface["contract_only_tools"])
        self.assertIn("SOC-T05", self.p["open_gates"])

    def test_cell_names_fit_the_evidence_schema(self):
        schema = json.loads((ROOT / "schemas/user-acceptance-evidence.schema.json").read_text())
        pattern = schema["properties"]["human_owner_evidence"]["properties"]["scenarios"]["items"]["properties"]["id"]["pattern"]
        self.assertTrue(all(re.search(pattern, c["cell"]) for c in self.p["cells"]))

    def test_long_measurements_keep_their_size(self):
        text = {k: a["what"] for k, a in self.p["assertions"].items()}
        self.assertIn("24 hours", text["J09.02-a"])
        self.assertIn("200 runs each", text["J04.05-d"])
        self.assertEqual(self.p["at_least"]["J09.08-a"]["people"], 10)

    # -- a gap must stop the build
    def test_a_new_operation_is_noticed(self):
        self.swap(plan.CORE + "native.rs", '        ("ath.inventory", 1) => AthRead', '        ("data.fields.list", 1) => None,\n        ("ath.inventory", 1) => AthRead', "data.fields.list")

    def test_a_new_operation_offered_and_accepted_is_noticed(self):
        def change(path, body):
            if path == plan.CORE + "native.rs":
                return body.replace('        ("ath.inventory", 1) => AthRead', '        ("data.fields.list", 1) => None,\n        ("ath.inventory", 1) => AthRead', 1)
            return body.replace('"work.tenant.verify",', '"data.fields.list","work.tenant.verify",', 1) if path == plan.CONTRACT else body
        self.assertIn('"work.tenant.verify",', plan.text(plan.CONTRACT))
        self.refused(change, "operation without a check: data.fields.list")

    def test_a_new_portal_page_is_noticed(self):
        self.swap(plan.GATE + "member/console/model.rs", '    ("overview", "Overview"', '    ("vault", "Vault", "SYSTEM", "key"),\n    ("overview", "Overview"', "Portal page without a check: vault")

    def test_a_new_portal_action_is_noticed(self):
        self.swap(plan.GATE + "member/console/portal.rs", '        "acquire" => (None, "files"),', '        "acquire" => (None, "files"),\n        "share" => (None, "files"),', "Portal action without a check: share")
        self.swap(plan.GATE + "member/console/groups.rs", '        "capability" => capability(c, actor, input).await,', '        "capability" => capability(c, actor, input).await,\n        "audit" => capability(c, actor, input).await,', "Portal action without a check: groups/audit")
        self.swap(plan.GATE + "member/console/applications.rs", '        "add" => {', '        "share" => {}\n        "add" => {', "Portal action without a check: applications/share")

    def test_delegated_administration_actions_are_discovered_or_refused(self):
        original = plan.text
        def source(path):
            if path.endswith("/vault.rs"):
                return '    match action {\n        "lock" => lock(),\n        _ => invalid(),\n    }'
            return original(path).replace('        ("groups", action) =>', '        ("vault", action) => vault::write(c, action),\n        ("groups", action) =>')
        with mock.patch.object(plan, "text", source):
            self.assertIn("write vault/lock", plan.administration())
        self.swap(plan.GATE + "member/console/groups.rs", '        "capability" =>', '        SOME_ACTION =>', "groups")

    def test_a_new_portal_route_is_noticed(self):
        self.swap(plan.GATE + "member/console.rs", '.route("/native-login/member/logout", post(logout))', '.route("/native-login/member/logout", post(logout)).route("/native-login/member/export", get(home))', "Portal route without a check")

    def test_a_new_schema_value_is_noticed(self):
        self.swap(plan.CONTRACT, '"contextclick"', '"contextclick","tripleclick"', "without a check: tripleclick")

    def test_a_new_configuration_key_and_command_are_noticed(self):
        self.swap(plan.CORE + "config.rs", "    pub(crate) native_reads: bool,", "    pub(crate) native_reads: bool,\n    pub(crate) public_share: bool,", "configuration key without a check: public_share")
        self.swap(plan.CORE + "main.rs", "usage: reach-core check-config CONFIG", "usage: reach-core check-config CONFIG usage: reach-core rotate-key CONFIG", "operator command without a check: rotate-key")

    def test_a_weakened_gate_is_noticed_and_write_does_not_bless_it(self):
        self.swap("docs/FULL_USER_E2E.md", "Ten authorized simultaneous users", "Two users", "U07: phrase is not in the gate text")
        self.swap("docs/TEST_PLAN.md", "p95 ≤ 3×", "p95 ≤ 30×", "changed since it was reviewed: ARCH-02")

    def test_a_longer_gate_is_noticed(self):
        self.swap("docs/FULL_USER_E2E.md", "Independent sessions, role/tenant isolation", "Independent sessions, passkey rotation, role/tenant isolation", "U15: no assertion for: passkey rotation")

    def test_a_new_tool_field_is_noticed(self):
        self.swap(plan.CONTRACT, '"total_bytes"', '"total_size"', "changed since it was reviewed: tool:file_put")

    def test_an_emptied_step_is_noticed(self):
        lines = copy.deepcopy(spec.ASSERT)
        lines["J08.03"] = ["a POS BR B APAC MW | W1 | x"]
        with mock.patch.object(spec, "ASSERT", lines), self.assertRaises(plan.PlanError):
            plan.build()

    def test_a_dropped_kind_is_noticed(self):
        lines = copy.deepcopy(spec.ASSERT)
        lines["J04.03"] = [l for l in lines["J04.03"] if " NEG " not in l]
        with mock.patch.object(spec, "ASSERT", lines), self.assertRaisesRegex(plan.PlanError, "J04.03: NEG is missing"):
            plan.build()

    # -- order
    def test_schedule_keeps_dependencies_and_locks(self):
        got = plan.schedule(self.p)
        span = {s: (a, b) for a, b, s in got["rows"]}
        for step, (start, _) in span.items():
            for before in self.p["steps"][step]["after"]:
                self.assertGreaterEqual(start, span[before][1] - 1, step)
        load = span["J09.08"]
        self.assertFalse([s for s, (a, b) in span.items() if s != "J09.08" and a < load[1] - 1 and b > load[0] + 1 and "dev-core:S" in self.p["steps"][s]["locks"]])
        self.assertGreater(got["longest_chain_min"], 1440)
        self.assertIn("J09.08", plan.schedule(self.p, without=["DESKTOPS"])["left_out"])
        self.assertIn("J09.02", plan.schedule(self.p, without=["DESKTOPS"])["left_out"])

    def test_every_request_of_administration_and_every_page_with_a_hyphen_is_in_the_plan(self):
        """Until 2026-12-29 the JSON interface was not read at all, and `desktop-networks` was dropped without a word."""
        surface = self.p["surface"]
        self.assertIn("administration/desktop-networks", surface["portal_pages"])
        for name in ("read desktop-networks", "write desktop-networks/preview-remove", "write desktops/check", "write network/confirm", "write backup/upload", "write alerts/test", "write support/make", "write password"):
            self.assertIn(name, surface["admin_api"])
        self.assertEqual(sorted(self.p["routes"]["admin_requests"]), surface["admin_api"])

    def test_a_new_request_of_administration_is_refused_without_a_check(self):
        console = plan.GATE + "member/console/"
        self.swap(console + "api.rs", '        "audit" => audit(&c, &actor, &query),', '        "audit" => audit(&c, &actor, &query),\n        "new-area" => audit(&c, &actor, &query),', "read new-area")
        self.swap(console + "api.rs", '        ("timezone", "") => ', '        ("timezone", "forget") => gone(),\n        ("timezone", "") => ', "write timezone/forget")
        self.swap(console + "api.rs", '        ("timezone", "") => ', '        ("other", action) => gone(action),\n        ("timezone", "") => ', "handed on to a file nobody reads")
        self.swap(console + "desktops.rs", '        "delete" => {', '        "clone" => {}\n        "delete" => {', "write desktops/clone")
        self.swap(plan.CORE + "alerts.rs", '            "test" => self', '            "mute" => self.mute(),\n            "test" => self', "write alerts/mute")

    def test_a_task_of_administration_that_is_written_differently_is_not_overlooked(self):
        self.swap(plan.GATE + "member/console/portal.rs", '("mfa", "Multi-Factor Authentication", "all")', '("mfa", concat!("Multi", "-Factor"), "all")', "read, 16 declared")

    def test_a_measurement_needs_the_number_that_decides_it(self):
        with mock.patch.dict(spec.LIMITS):
            del spec.LIMITS["J02.03-f"]
            with self.assertRaises(plan.PlanError) as caught:
                plan.build()
        self.assertIn("measurement needs its limits", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
