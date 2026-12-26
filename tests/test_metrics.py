import unittest

from boundsoc.policy import minute
from boundsoc.replay import measure, read, replay


class MetricTests(unittest.TestCase):
    def setUp(self):
        self.case = read("c17.json")
        self.full = read("scenarios.json")["full"]
        self.small = read("scenarios.json")["constrained"]

    def test_d6_both_clocks(self):
        for scenario, gap, exposure, late in [(self.full, 2, 5, 0), (self.small, 85, 88, 58)]:
            result = replay(self.case, scenario)
            self.assertEqual(result["tasks"]["D6"]["gap_minutes"], gap)
            self.assertEqual(result["forwarding"]["exposure_minutes"], exposure)
            self.assertEqual(result["forwarding"]["late_minutes"], late)
            self.assertEqual(result["forwarding"]["deadline_met"], late == 0)

    def test_delayed_confirmation_changes_gap_only(self):
        self.full["records"][-1]["observed_at"] = "09:45"
        result = replay(self.case, self.full)
        self.assertEqual(result["tasks"]["D6"]["gap_minutes"], 35)
        self.assertEqual(result["forwarding"]["exposure_minutes"], 5)
        self.assertTrue(result["forwarding"]["deadline_met"])

    def test_deadline_boundary(self):
        self.full["records"][-1].update(time="09:37", observed_at="09:37")
        self.full["rule_recheck"]["time"] = "09:37"
        self.assertTrue(replay(self.case, self.full)["forwarding"]["deadline_met"])

    def test_first_authorization_and_first_valid_confirmation(self):
        card = replay(self.case, self.full)["history"]["D6"][0]
        renewed = dict(card, time="09:11")
        original = self.full["records"][-1]
        records = [dict(original, observed_at="09:35"), original]
        task = measure([renewed, card], records, "10:40")
        self.assertEqual(task["gap_minutes"], 2)

    def test_wrong_receipt_does_not_close_task(self):
        for key, value in [("source", "ticket_history"), ("decision", "D4"),
                           ("effect", "ticket_opened"), ("target", "U7/R8")]:
            with self.subTest(key=key):
                scenario = read("scenarios.json")["full"]
                scenario["records"][-1][key] = value
                result = replay(self.case, scenario)
                self.assertEqual(len(result["unmatched_records"]), 1)
                self.assertEqual(result["tasks"]["D6"]["state"], "unverified")
                self.assertIsNone(result["forwarding"]["deadline_met"])

    def test_pre_authorization_receipt_is_unmatched(self):
        self.full["records"][1]["time"] = "09:09"
        result = replay(self.case, self.full)
        self.assertEqual(len(result["unmatched_records"]), 1)
        self.assertEqual(result["tasks"]["D5"]["state"], "unverified")

    def test_late_record_and_pending_work(self):
        self.small["records"][-1]["observed_at"] = "10:41"
        result = replay(self.case, self.small)
        task = result["tasks"]["D6"]
        self.assertIsNone(task["gap_minutes"])
        self.assertEqual(task["effects"]["rule_removed"]["unverified_minutes"], 90)
        self.assertEqual(result["tasks"]["D3"], {"state": "pending", "pending_minutes": 90})
        self.assertEqual(result["tasks"]["D4"], {"state": "blocked"})

    def test_manual_recheck_is_required(self):
        for key, value in [("policy", "P4"), ("target", "U7/R8"), ("actor", "mail_adapter"),
                           ("destination", "changed.invalid"), ("config_preserved", False)]:
            with self.subTest(key=key):
                scenario = read("scenarios.json")["constrained"]
                scenario["rule_recheck"][key] = value
                result = replay(self.case, scenario)
                self.assertFalse(result["rule_recheck_passed"])
                self.assertEqual(result["tasks"]["D6"]["state"], "unverified")
                self.assertEqual(len(result["unmatched_records"]), 1)

    def test_d5_requires_both_effects(self):
        partial = replay(self.case, self.full)["tasks"]["D5"]
        self.assertEqual(partial["state"], "partial")
        self.assertIsNone(partial["gap_minutes"])
        self.assertEqual(partial["effects"]["sessions_revoked"]["gap_minutes"], 1)
        self.full["records"].append(dict(self.full["records"][1], effect="reset_required",
                                          time="09:12", observed_at="09:13"))
        complete = replay(self.case, self.full)["tasks"]["D5"]
        self.assertEqual(complete["state"], "verified")
        self.assertEqual(complete["gap_minutes"], 3)

    def test_unknown_resource_is_rejected(self):
        self.small["removed"].append("typo")
        with self.assertRaisesRegex(ValueError, "Unknown resources"):
            replay(self.case, self.small)

    def test_malformed_times(self):
        for value in ("9:00", "13:65", "24:00"):
            with self.assertRaises(ValueError):
                minute(value)
        self.full["records"][-1]["observed_at"] = "09:11"
        with self.assertRaisesRegex(ValueError, "precedes effect"):
            replay(self.case, self.full)
