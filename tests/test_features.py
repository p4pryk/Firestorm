"""Regression tests for control stability, custom rules, run comparison and exports."""

import contextlib
import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import main
import rules
from history import diff_runs, json_report, load_previous
from runner import ScanConfig, control_stability, csv_text, planned_requests, run_scan
from tests.fixture import fixture

CORPUS = {"lab": [{"name": "marker", "value": "firestorm-marker"}]}


class FixtureCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ctx = fixture()
        cls.server, cls.url = cls.ctx.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.ctx.__exit__(None, None, None)

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main.main(list(args))
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()


class ControlStabilityTests(FixtureCase):
    def test_repeated_controls_are_recorded_and_counted(self):
        config = ScanConfig(self.url, interval=0, control_samples=3)
        result = run_scan(config, CORPUS)
        controls = [row for row in result["rows"] if row["phase"] == "baseline"]
        self.assertEqual(len(controls), 9)
        self.assertEqual(result["requests"], 12)
        self.assertEqual(result["planned"], planned_requests(CORPUS, True, 3))
        self.assertTrue(all(row["control_stability"] == 1.0 for row in controls))
        self.assertTrue(all(not key.startswith("_") for row in result["rows"] for key in row))

    def test_single_control_has_no_stability_claim(self):
        result = run_scan(ScanConfig(self.url, interval=0), CORPUS)
        self.assertTrue(all(row["control_stability"] is None for row in result["rows"]))

    def test_controls_with_different_statuses_are_inconclusive(self):
        samples = [
            {"status": 200, "body_truncated": False, "_body": "a"},
            {"status": 403, "body_truncated": False, "_body": "a"},
        ]
        self.assertEqual(control_stability(samples), 0.0)
        baseline = {"result": "no_block_signal", "_unstable": True, "content_type_class": "html"}
        row = {"status": 200, "content_type_class": "json"}
        self.assertEqual(rules.comparison_signals(row, baseline), (None, ()))

    def test_noisy_control_lowers_the_divergence_bar(self):
        self.assertEqual(rules.divergence_threshold(), rules.DIVERGENCE_RATIO)
        self.assertAlmostEqual(rules.divergence_threshold(stability=0.6), 0.55)
        self.assertEqual(rules.divergence_threshold(stability=1.0), rules.DIVERGENCE_RATIO)
        baseline = {"result": "no_block_signal", "body_truncated": False}
        row = {"status": 200, "body_truncated": False}
        kwargs = {"body": "abcdefghij", "baseline_body": "abcdefgXYZ"}
        _, strict = rules.comparison_signals(row, baseline, **kwargs)
        _, noisy = rules.comparison_signals(row, baseline, stability=0.6, **kwargs)
        self.assertIn("body_divergence", {signal.code for signal in strict})
        self.assertNotIn("body_divergence", {signal.code for signal in noisy})

    def test_budget_can_stop_between_control_samples(self):
        result = run_scan(ScanConfig(self.url, interval=0, max_requests=2, control_samples=3), CORPUS)
        self.assertEqual(result["requests"], 2)
        self.assertEqual(result["stop_reason"], "budget_reached")


class RuleFileTests(FixtureCase):
    def write(self, directory, data):
        path = Path(directory) / "rules.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return str(path)

    def test_custom_phrase_extends_defaults(self):
        with tempfile.TemporaryDirectory() as directory:
            ruleset = rules.load_ruleset(self.write(directory, {"denial_phrases": ["Fixture Response"]}))
        self.assertIn("request blocked", ruleset.denial_phrases)
        result = run_scan(ScanConfig(self.url, interval=0, rules=ruleset), CORPUS)
        probes = [row for row in result["rows"] if row["phase"] == "probe"]
        self.assertTrue(all(row["result"] == "block_signal" for row in probes))
        self.assertTrue(all(row["confirmation"] == "unconfirmed" for row in probes))
        # The control hit the same phrase, so no normal behavior was established.
        self.assertTrue(all(row["comparison"] == "baseline_inconclusive" for row in probes))

    def test_replace_drops_builtin_phrases(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write(directory, {"denial_phrases": ["custom wall"], "replace_denial_phrases": True})
            ruleset = rules.load_ruleset(path)
        self.assertEqual(ruleset.denial_phrases, ("custom wall",))
        self.assertEqual(rules.classify(200, "Request blocked", ruleset=ruleset)[0], "no_block_signal")

    def test_thresholds_are_applied(self):
        ruleset = rules.RuleSet(latency_factor=2, latency_floor_ms=100)
        baseline = {"result": "no_block_signal", "elapsed_ms": 50}
        _, signals = rules.comparison_signals({"status": 200, "elapsed_ms": 120}, baseline, ruleset=ruleset)
        self.assertIn("latency_outlier", {signal.code for signal in signals})

    def test_invalid_rule_files_are_rejected(self):
        bad = [
            {"unknown": 1},
            {"denial_phrases": ["abc"]},
            {"denial_phrases": "request"},
            {"divergence_ratio": 0},
            {"divergence_ratio": True},
            {"latency_factor": 0.5},
            {"replace_denial_phrases": "yes"},
            ["not", "an", "object"],
        ]
        with tempfile.TemporaryDirectory() as directory:
            for data in bad:
                with self.subTest(data=data), self.assertRaises(ValueError):
                    rules.load_ruleset(self.write(directory, data))

    def test_cli_rejects_bad_rules_before_networking(self):
        with tempfile.TemporaryDirectory() as directory:
            before = len(self.server.hits)
            code, _, err = self.cli("--url", self.url, "--rules", self.write(directory, {"x": 1}), "--no-csv")
        self.assertEqual(code, 2)
        self.assertIn("unknown key", err)
        self.assertEqual(len(self.server.hits), before)


class CompareTests(FixtureCase):
    def test_identical_runs_have_no_changes(self):
        first = run_scan(ScanConfig(self.url, interval=0), CORPUS)["rows"]
        previous = list(csv.DictReader(io.StringIO(csv_text(first))))
        second = run_scan(ScanConfig(self.url, interval=0), CORPUS)["rows"]
        changes = diff_runs(previous, second)
        self.assertEqual((changes["changed"], changes["added"], changes["removed"]), ([], [], []))
        self.assertEqual(changes["unchanged"], len(second))

    def test_status_and_result_changes_are_reported(self):
        first = run_scan(ScanConfig(self.url, interval=0), CORPUS)["rows"]
        previous = list(csv.DictReader(io.StringIO(csv_text(first))))
        second = run_scan(ScanConfig(self.url + "deny", interval=0), CORPUS)["rows"]
        changed = diff_runs(previous, second)["changed"]
        self.assertEqual(len(changed), len(second))
        self.assertEqual(changed[0]["deltas"]["status"], ("200", "403"))
        self.assertEqual(changed[0]["deltas"]["result"], ("no_block_signal", "ambiguous"))

    def test_added_removed_and_timing_noise(self):
        row = {"phase": "probe", "category": "c", "name": "n", "method": "GET+Query", "status": 200}
        row.update(result="no_block_signal", comparison="same_sample", signals="reflected")
        noisy = {**row, "signals": "latency_outlier;reflected"}
        other = {**row, "name": "other"}
        changes = diff_runs([row, other], [noisy, {**row, "name": "new"}])
        self.assertEqual(changes["changed"], [])
        self.assertEqual([item["name"] for item in changes["added"]], ["new"])
        self.assertEqual([item["name"] for item in changes["removed"]], ["other"])

    def test_formula_neutralized_names_still_match(self):
        row = {"phase": "probe", "category": "=c", "name": "@n", "method": "GET+Query", "status": 200}
        row.update(result="no_block_signal", comparison="same_sample", signals="")
        previous = list(csv.DictReader(io.StringIO(csv_text([{**row, "id": 1}]))))
        self.assertEqual(diff_runs(previous, [row])["unchanged"], 1)

    def test_older_csv_without_signal_column_is_not_a_change(self):
        old = {"phase": "probe", "category": "c", "name": "n", "method": "GET+Query", "status": "200"}
        old.update(result="no_block_signal", comparison="same_sample")
        new = {**old, "status": 200, "signals": "reflected"}
        self.assertEqual(diff_runs([old], [new])["changed"], [])

    def test_non_firestorm_csv_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "other.csv"
            path.write_text("a,b\n1,2\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_previous(path)

    def test_cli_compare_json_and_same_file(self):
        with tempfile.TemporaryDirectory() as directory:
            results, report = str(Path(directory) / "run.csv"), str(Path(directory) / "run.json")
            base = ["--url", self.url, "--pack", "reflection", "--interval", "0", "--csv", results, "--plain"]
            self.assertEqual(self.cli(*base)[0], 0)
            # The same path is read as the previous run, then overwritten.
            code, out, _ = self.cli(*base, "--compare", results, "--json", report)
            data = json.loads(Path(report).read_text(encoding="utf-8"))
        self.assertEqual(code, 0)
        self.assertIn("CHANGES SINCE PREVIOUS RUN", out)
        self.assertEqual(data["confirmation"], "unconfirmed")
        self.assertEqual(data["changes"]["changed"], [])
        self.assertEqual(data["summary"]["probe_rows"] + data["summary"]["control_rows"], len(data["rows"]))
        self.assertNotIn("_body", data["rows"][0])


class ExportAndCatalogTests(FixtureCase):
    def test_json_report_has_no_private_fields(self):
        config = ScanConfig(self.url + "echo", interval=0)
        outcome = run_scan(config, CORPUS)
        data = json.loads(json_report(config, outcome))
        self.assertNotIn("changes", data)
        # The echo endpoint reflects the neutral control as well as the probe.
        self.assertEqual(data["summary"]["signals"]["reflected"], 6)
        self.assertTrue(all("_body" not in row and "value" not in row for row in data["rows"]))

    def test_list_and_describe_send_no_requests(self):
        before = len(self.server.hits)
        code, out, _ = self.cli("--list-packs", "--plain")
        self.assertEqual(code, 0)
        self.assertIn("parameter_pollution", out)
        code, out, _ = self.cli("--describe", "--pack", "reflection", "--plain")
        self.assertEqual(code, 0)
        self.assertIn("template_literal_marker", out)
        self.assertIn("GET+Cookie", out)
        self.assertEqual(len(self.server.hits), before)

    def test_control_samples_range_is_validated(self):
        for value in ("0", "6"):
            code, _, err = self.cli("--url", self.url, "--control-samples", value)
            self.assertEqual(code, 2)
            self.assertIn("control samples", err)

    def test_report_shows_matrix_and_status_difference(self):
        code, out, _ = self.cli(
            "--url", self.url + "boundary", "--pack", "boundaries", "--interval", "0", "--no-csv", "--plain"
        )
        self.assertEqual(code, 0)
        self.assertIn("COVERAGE MATRIX", out)
        self.assertIn("different status", out)


@unittest.skipUnless(os.name == "posix", "needs a pseudo-terminal")
class DashboardTtyTests(FixtureCase):
    def test_live_dashboard_runs_on_a_real_terminal(self):
        import pty

        master, slave = pty.openpty()
        env = {**os.environ, "COLUMNS": "120", "LINES": "40", "TERM": "xterm-256color"}
        env.pop("NO_COLOR", None)
        args = [sys.executable, "main.py", "--url", self.url, "--pack", "reflection"]
        args += ["--interval", "0.01", "--no-csv"]
        process = subprocess.Popen(
            args, stdin=slave, stdout=slave, stderr=slave, env=env, cwd=Path(__file__).parent.parent
        )
        os.close(slave)
        chunks = []
        try:
            while True:
                try:
                    data = os.read(master, 65536)
                except OSError:
                    break
                if not data:
                    break
                chunks.append(data)
            code = process.wait(timeout=30)
        finally:
            os.close(master)
            if process.poll() is None:
                process.kill()
                process.wait()
        output = b"".join(chunks).decode("utf-8", errors="replace")
        self.assertEqual(code, 0, output[-2000:])
        self.assertIn("\x1b[?1049h", output)  # dashboard entered the alternate screen
        self.assertIn("\x1b[?1049l", output)  # and left it before the report
        self.assertIn("LIVE FEED", output)
        report = output.rsplit("\x1b[?1049l", 1)[1]
        self.assertIn("RUN SUMMARY", report)
        self.assertIn("EVIDENCE BOUNDARY", report)
        self.assertNotIn("Traceback", output)


if __name__ == "__main__":
    unittest.main()
