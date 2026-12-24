#!/usr/bin/env python3
"""Static Reach journey map checks; never contacts a host."""
import json
import sys
import unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import reach_user_journey_plan as plan

class JourneyPlanTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.p=plan.build()
    def test_complete_original_contract(self):
        p=self.p
        expected=dict(journeys=55,original_gate_ids=212,tool_names=41,profiles=14,
                      tool_profile_cells=361,frozen_native=66,selected_operations=16,change_actions=15,supplemental_table_ids=147)
        self.assertEqual(p["counts"],expected)
        for prefix,n,width in (("U",19,2),("S",15,2),("FR-",26,2),("API-FR-",9,2),("RDP-FR-",10,2),
                               ("PH-FR-",6,2),("W",13,1),("V",8,1),("NR-T",8,2),
                               ("SOC-T",6,2),("API-T",8,2),("ARCH-",15,2),("ID-",9,2),("CALL-",6,2),("AL-",14,2),("T",14,2)):
            for k in range(1,n+1):
                id=prefix+str(k).zfill(width)
                self.assertIn(id,p["gate_inventory"],id)
                self.assertTrue(p["gate_inventory"][id]["steps"],id)
    def test_frozen_and_runtime_surfaces_disjoint_status(self):
        p=self.p
        self.assertEqual({t for v in p["tool_profiles"].values() for t in v},set(p["tools"]))
        for name in ["registered_workspace_with_native_preview","desktop_with_native_preview"]:
            self.assertIn("execute_operation",p["tool_profiles"][name])
            self.assertIn("work_open",p["tool_profiles"][name])
        self.assertTrue(all(o["classification"]=="FROZEN_COMPATIBILITY_NOT_LIVE_AUTHORITY" for o in p["baseline_native"].values()))
    def test_three_report_workflows_both_actual_clients(self):
        p=self.p
        for n in range(1,4):
            row=p["steps"][f"J03.0{n}"]
            self.assertIn("both actual clients",row["actors"])
            self.assertIn(f"E2E-0{n}",row["refs"])
            self.assertIn("actual" if n>1 else "official",row["witness"])
        self.assertEqual(p["steps"]["FUT.01"]["mode"],"DEFERRED")
        self.assertIn("24-hour",p["steps"]["J09.02"]["journey"])
        self.assertIn("G3",p["steps"]["J06.01"]["witness"])
    def test_outputs_are_current(self):
        self.assertEqual(json.loads(plan.MACHINE.read_text()),self.p)
        self.assertEqual(plan.OUT.read_text(),plan.render(self.p))
        progress=json.loads(plan.PROGRESS.read_text()); self.assertEqual(progress,plan.progress_template(self.p))
        self.assertTrue(all(v["status"]=="NOT_RUN" for v in progress["cells"]))
        for n in range(1,4): self.assertEqual({r["client"] for r in progress["cells"] if r["step"]==f"J03.0{n}"},{"ChatGPT","Claude"})
    def test_each_tool_and_operation_has_valid_mission(self):
        for group in ("tools","selected_operations","object_change_actions"):
            for id,step in self.p[group].items():self.assertIn(step,self.p["steps"],id)
        for id,v in self.p["baseline_native"].items():self.assertIn(v["step"],self.p["steps"],id)

if __name__=="__main__":unittest.main()
