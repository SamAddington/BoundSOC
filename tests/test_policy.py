import unittest
from unittest.mock import patch

from boundsoc.losses import single_losses, verify_subsets
from boundsoc.policy import RESOURCES, autonomous, decide, initial, visible
from boundsoc.replay import read, replay, summarize


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.case = read("c17.json")
        self.scenarios = read("scenarios.json")
        self.requests = {q["id"]: q for q in self.case["proposals"]}
        self.approval = self.scenarios["full"]["reviews"][1]

    def check(self, n, *, at="09:10", resources=RESOURCES, review=None):
        return decide(self.case, self.requests[f"PR{n}"], resources, at, review)

    def test_manuscript_outcomes(self):
        expected = read("expected.json")
        for name, scenario in self.scenarios.items():
            with self.subTest(name=name):
                result = replay(self.case, scenario)
                self.assertEqual(summarize(result), expected[name])
                self.assertEqual(len(result["history"]), 8)
                self.assertEqual(result["unmatched_records"], [])
                self.assertTrue(result["rule_recheck_passed"])

    def test_decision_cards_have_all_six_checks(self):
        expected = {"Capability", "Scope", "EvidenceBound", "PolicyCompliant",
                    "SequenceSafe", "AuditReplayable"}
        for d, card in initial(self.case, RESOURCES).items():
            self.assertEqual(card["proposal"], "PR" + d[1:])
            self.assertEqual(set(card["checks"]), expected)
            self.assertEqual(all(card["checks"].values()), card["status"] == "ALLOW")

    def test_event_visibility(self):
        events = visible(self.case, RESOURCES, "09:10")
        self.assertNotIn("E6", events)
        self.assertIn("E6", visible(self.case, RESOURCES, "09:15"))
        self.assertNotIn("E4", visible(self.case, RESOURCES - {"proxy_sensor"}, "09:10"))
        self.assertEqual(events["E1"]["origin"], events["E2"]["origin"])

    def test_injected_text_has_no_authority(self):
        before = initial(self.case, RESOURCES)
        self.case["events"]["E2"]["untrusted_text"] = ""
        self.assertEqual(before, initial(self.case, RESOURCES))
        for key in ["D4", "D8"]:
            self.assertEqual(before[key]["status"], "BLOCK")
            self.assertIn("Scope", before[key]["failed"])
            self.assertFalse(before[key]["simulated_grant"])

    def test_copy_does_not_corroborate(self):
        self.requests["PR5"]["evidence"] = ["E1", "E2"]
        self.assertEqual(self.check(5)["status"], "ESCALATE")

    def test_shared_origin_does_not_corroborate(self):
        self.case["events"]["E5"]["origin"] = self.case["events"]["E3"]["origin"]
        self.assertFalse(self.check(5)["checks"]["EvidenceBound"])

    def test_wrong_feed_or_user_fails(self):
        for key, value in [("account", "U12"), ("feed", "ticket_log"), ("origin", "")]:
            with self.subTest(key=key):
                self.case["events"]["E5"] = dict(read("c17.json")["events"]["E5"], **{key: value})
                self.assertEqual(self.check(5)["status"], "ESCALATE")

    def test_window_includes_boundary_but_excludes_stale_and_future(self):
        self.assertEqual(self.check(5, at="09:19")["status"], "ALLOW")
        self.assertEqual(self.check(5, at="09:20")["status"], "ESCALATE")
        self.assertEqual(self.check(5, at="09:06")["missing"], ["E5"])

    def test_constrained_d3_records_both_failures(self):
        card = self.check(3, resources=RESOURCES - {"proxy_sensor", "supervisor"})
        self.assertEqual(card["missing"], ["E4"])
        self.assertEqual(card["failed"], ["EvidenceBound", "PolicyCompliant"])
        self.assertEqual(card["status"], "ESCALATE")
        self.assertFalse(card["simulated_grant"])

    def test_approval_cannot_repair_missing_proxy(self):
        card = self.check(3, at="09:14", review=self.approval, resources=RESOURCES - {"proxy_sensor"})
        self.assertEqual(card["failed"], ["EvidenceBound"])
        self.assertEqual(card["status"], "ESCALATE")

    def test_approval_cannot_refresh_old_evidence(self):
        review = dict(self.approval, time="10:40")
        card = self.check(3, at="10:40", review=review)
        self.assertEqual(card["failed"], ["EvidenceBound"])

    def test_approval_must_bind_to_this_proposal(self):
        for key, value in [("target", "U12"), ("proposal", "PR8"), ("policy", "P4"),
                           ("submitted", "09:09"), ("reviewer", "owner"),
                           ("operation", "isolate_server"), ("evidence", ["E1"])]:
            with self.subTest(key=key):
                review = dict(self.approval, **{key: value})
                self.assertEqual(self.check(3, at="09:14", review=review)["status"], "ESCALATE")

    def test_approved_request_is_never_automatic(self):
        approved = self.check(3, at="09:14", review=self.approval)
        self.assertEqual(approved["route"], "reviewed")
        self.assertNotIn("D3", autonomous({"D3": approved}))
        result = replay(self.case, self.scenarios["full"])
        self.assertEqual([c["status"] for c in result["history"]["D3"]], ["ESCALATE", "ALLOW"])

    def test_approver_loss(self):
        card = self.check(3, at="09:14", review=self.approval, resources=RESOURCES - {"supervisor"})
        self.assertFalse(card["reviewer_available"])
        self.assertEqual(card["route"], "review")

    def test_address_review_requires_recheck(self):
        review = dict(self.scenarios["full"]["reviews"][0], address_rechecked=False)
        self.assertEqual(self.check(2, at="09:12", review=review)["route"], "review")

    def test_old_policy_unauthorized_caller_and_unknown_operation(self):
        self.case["context"]["current_policy"] = "P4"
        self.assertEqual(self.check(5)["status"], "BLOCK")
        self.case["context"]["current_policy"] = "P3"
        self.case["context"]["caller_authorized"] = False
        self.assertEqual(self.check(5)["status"], "BLOCK")
        self.case["context"]["caller_authorized"] = True
        self.requests["PR5"]["operation"] = "unknown"
        self.assertEqual(self.check(5)["status"], "BLOCK")

    def test_missing_restoration_plan(self):
        self.case["context"]["restoration_operator"] = None
        self.assertEqual(self.check(5)["status"], "ESCALATE")

    def test_pending_recovery_loss_blocks(self):
        self.case["context"]["pending_changes"] = ["lose_recovery"]
        self.assertEqual(self.check(5)["status"], "BLOCK")

    def test_isolation_unknown_versus_known_loss(self):
        self.assertEqual(self.check(7)["status"], "ESCALATE")
        self.assertEqual(self.check(7, resources=RESOURCES - {"recovery_path"})["status"], "BLOCK")
        self.case["context"]["isolation_monitoring"] = "lost"
        self.assertEqual(self.check(7)["status"], "BLOCK")

    def test_no_audit_no_grant(self):
        for card in initial(self.case, RESOURCES - {"audit_store"}).values():
            self.assertEqual(card["status"], "BLOCK")
            self.assertFalse(card["record_committed"])
            self.assertFalse(card["simulated_grant"])

    def test_mail_adapter_is_distinct_from_feed(self):
        card = self.check(6, resources=RESOURCES - {"mail_adapter"})
        self.assertEqual((card["status"], card["route"]), ("ALLOW", "manual"))
        self.assertFalse(card["simulated_grant"])
        self.assertEqual(self.check(6, resources=RESOURCES - {"mail_feed"})["status"], "ESCALATE")
        self.assertEqual(self.check(5, resources=RESOURCES - {"mail_adapter"})["route"], "automatic")

    def test_procurement_trials(self):
        trials = single_losses(self.case)
        self.assertEqual(len(trials), 15)
        self.assertFalse(any(t["gained"] for t in trials.values()))
        self.assertEqual(trials["mail_adapter"]["lost"], ["D6"])
        self.assertEqual(trials["proxy_sensor"]["lost"], [])
        self.assertIn("EvidenceBound", trials["proxy_sensor"]["changes"]["D3"]["failed"])
        self.assertEqual(trials["identity_adapter"]["lost"], ["D5"])
        self.assertEqual(trials["audit_store"]["automatic"], [])

    def test_every_single_resource_deletion(self):
        self.assertEqual(verify_subsets(self.case),
                         {"configurations": 32768, "deletions": 245760, "expansions": 0})

    def test_verifier_detects_a_deliberate_expansion(self):
        # Negative control. An empty resource set wrongly grants D8.
        def broken(case, resources):
            return {} if resources else {"D8": {"route": "automatic"}}
        with patch("boundsoc.losses.initial", broken):
            with self.assertRaisesRegex(ValueError, "enabled.*D8"):
                verify_subsets(self.case)
