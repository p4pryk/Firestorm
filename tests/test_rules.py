"""Regression tests for the declarative observation rule engine.

Every assertion checks that a signal is recorded as an *observation*; none of them
assert a confirmed WAF block or exploit, because the engine never claims one.
"""

import unittest

from firestorm import rules
from firestorm.engine import FIELDS, detect_blocked
from firestorm.runner import ScanConfig, run_scan
from tests.fixture import fixture


def codes(signals):
    return {signal.code for signal in signals}


class ClassifyTests(unittest.TestCase):
    def test_result_contract_matches_legacy_wrapper(self):
        # detect_blocked must stay byte-for-byte compatible with classify().
        for status, body in [(200, ""), (403, ""), (503, ""), (302, ""), (429, ""), (418, "")]:
            result, reason, _ = rules.classify(status, body, {418})
            self.assertEqual((result, reason), detect_blocked(status, body, {418}))

    def test_denial_phrase_is_a_block_signal_but_unconfirmed(self):
        result, reason, signals = rules.classify(200, "Request blocked by policy")
        self.assertEqual(result, "block_signal")
        self.assertIn("may be application text or reflection", reason)
        self.assertIn("denial_phrase", codes(signals))

    def test_vendor_string_is_informational_not_a_block(self):
        result, _, signals = rules.classify(200, "Protected by Cloudflare")
        self.assertEqual(result, "no_block_signal")
        self.assertIn("vendor_string", codes(signals))
        self.assertNotIn("denial_phrase", codes(signals))

    def test_reflected_marker_is_detected(self):
        _, _, signals = rules.classify(200, "echo firestormABC123 back", probe_value="firestormABC123")
        self.assertIn("reflected", codes(signals))

    def test_short_marker_is_not_treated_as_reflection(self):
        _, _, signals = rules.classify(200, "ab in body", probe_value="ab")
        self.assertNotIn("reflected", codes(signals))

    def test_header_signals(self):
        _, _, signals = rules.classify(
            401, "", headers={"www-authenticate": "Basic", "retry-after": "30"}
        )
        self.assertIn("auth_challenge", codes(signals))
        self.assertIn("retry_after", codes(signals))

    def test_redirect_records_location_detail(self):
        _, _, signals = rules.classify(302, "", headers={"location": "/elsewhere"})
        redirect = next(signal for signal in signals if signal.code == "redirect")
        self.assertIn("Location", redirect.detail)

    def test_content_type_class(self):
        self.assertEqual(rules.content_type_class("application/json; charset=utf-8"), "json")
        self.assertEqual(rules.content_type_class("text/xml"), "xml")
        self.assertEqual(rules.content_type_class("text/html"), "html")
        self.assertEqual(rules.content_type_class(None), "none")
        self.assertEqual(rules.content_type_class("image/png"), "other")


class ComparisonTests(unittest.TestCase):
    def test_body_divergence_flagged_below_threshold(self):
        baseline = {"result": "no_block_signal", "body_truncated": False, "elapsed_ms": 10}
        row = {"status": 200, "body_truncated": False, "elapsed_ms": 10}
        similarity, signals = rules.comparison_signals(
            row, baseline, body="completely different body text", baseline_body="neutral control sample"
        )
        self.assertLess(similarity, rules.DIVERGENCE_RATIO)
        self.assertIn("body_divergence", codes(signals))

    def test_identical_body_is_not_divergent(self):
        baseline = {"result": "no_block_signal", "body_truncated": False, "elapsed_ms": 10}
        row = {"status": 200, "body_truncated": False, "elapsed_ms": 10}
        similarity, signals = rules.comparison_signals(row, baseline, body="same", baseline_body="same")
        self.assertEqual(similarity, 1.0)
        self.assertNotIn("body_divergence", codes(signals))

    def test_content_type_shift(self):
        baseline = {"result": "no_block_signal", "content_type_class": "html"}
        row = {"status": 200, "content_type_class": "json"}
        _, signals = rules.comparison_signals(row, baseline)
        self.assertIn("content_type_shift", codes(signals))

    def test_latency_outlier_needs_floor_and_factor(self):
        baseline = {"result": "no_block_signal", "elapsed_ms": 50, "body_truncated": False}
        slow = {"status": 200, "elapsed_ms": 400, "body_truncated": False}
        fast = {"status": 200, "elapsed_ms": 120, "body_truncated": False}
        self.assertIn("latency_outlier", codes(rules.comparison_signals(slow, baseline)[1]))
        self.assertNotIn("latency_outlier", codes(rules.comparison_signals(fast, baseline)[1]))

    def test_inconclusive_control_yields_no_comparison_signals(self):
        baseline = {"result": "ambiguous", "content_type_class": "html"}
        row = {"status": 200, "content_type_class": "json"}
        similarity, signals = rules.comparison_signals(row, baseline)
        self.assertIsNone(similarity)
        self.assertEqual(signals, ())


class RunnerIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ctx = fixture()
        cls.server, cls.url = cls.ctx.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.ctx.__exit__(None, None, None)

    def test_new_fields_present_and_private_fields_stripped(self):
        corpus = {"lab": [{"name": "echo", "value": "firestormREFLECT42"}]}
        result = run_scan(ScanConfig(self.url + "echo", interval=0), corpus)
        for key in ("content_type_class", "signals", "similarity"):
            self.assertIn(key, FIELDS)
        for row in result["rows"]:
            # Response bodies and working signal objects never leave the process.
            self.assertNotIn("_body", row)
            self.assertNotIn("_signals", row)
        probe = next(row for row in result["rows"] if row["phase"] == "probe")
        self.assertIn("reflected", probe["signals"])
        self.assertIsNotNone(probe["similarity"])
        self.assertEqual(probe["confirmation"], "unconfirmed")

    def test_signal_endpoint_records_denial_without_confirmation(self):
        corpus = {"lab": [{"name": "p", "value": "firestorm-probe"}]}
        result = run_scan(ScanConfig(self.url + "signal", interval=0), corpus)
        probes = [row for row in result["rows"] if row["phase"] == "probe"]
        self.assertTrue(all(row["result"] == "block_signal" for row in probes))
        self.assertTrue(all("denial_phrase" in row["signals"] for row in probes))
        self.assertTrue(all(row["confirmation"] == "unconfirmed" for row in probes))


if __name__ == "__main__":
    unittest.main()
