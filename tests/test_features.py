"""Regression tests for control stability, custom rules, run comparison and exports."""

import contextlib
import csv
import io
import json
import os
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

import main
from firestorm import rules
from firestorm.engine import transport_signal
from firestorm.expectations import evaluate, has_unmet, load_expectations
from firestorm.history import (
    diff_runs,
    headline,
    is_notable,
    json_report,
    load_previous,
    load_results,
    markdown_report,
)
from firestorm.html_report import html_report
from firestorm.runner import (
    ScanConfig,
    assign_response_groups,
    control_stability,
    csv_text,
    group_label,
    planned_requests,
    run_scan,
    schedule,
)
from firestorm.trend import build_trend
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


OUTCOME = {"stop_reason": "completed", "requests": 0, "planned": 0, "elapsed_seconds": 0.0}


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

    def test_watch_phrases_add_a_named_signal_without_changing_the_result(self):
        with tempfile.TemporaryDirectory() as directory:
            data = {"watch_phrases": {"lab_page": ["Fixture Response"], "absent": ["never present"]}}
            ruleset = rules.load_ruleset(self.write(directory, data))
        plain = run_scan(ScanConfig(self.url, interval=0), CORPUS)["rows"]
        watched = run_scan(ScanConfig(self.url, interval=0, rules=ruleset), CORPUS)["rows"]
        self.assertEqual([row["result"] for row in plain], [row["result"] for row in watched])
        self.assertTrue(all(row["signals"] == "watch_lab_page" for row in watched))
        # The control carries the phrase too, so it must not make every row notable.
        self.assertFalse(is_notable(watched[-1]))
        self.assertEqual(rules.signal_label("watch_lab_page"), "watch: lab page")
        codes = [code for code, _, _ in rules.signal_reference(ruleset)]
        self.assertIn("watch_absent", codes)
        page = html_report(ScanConfig(self.url, rules=ruleset), {**OUTCOME, "rows": watched}, None, ruleset)
        self.assertIn('class="badge watch">watch: lab page', page)
        self.assertIn("watch_phrases.lab_page", page)

    def test_invalid_watch_phrases_are_rejected(self):
        bad = (
            {"watch_phrases": []},
            {"watch_phrases": {"Bad Name": ["phrase"]}},
            {"watch_phrases": {"x": ["phrase"]}},
            {"watch_phrases": {"ok": []}},
            {"watch_phrases": {"ok": ["abc"]}},
            {"watch_phrases": {"ok": "phrase"}},
            {"watch_phrases": {f"name{i}": ["phrase"] for i in range(11)}},
        )
        with tempfile.TemporaryDirectory() as directory:
            for data in bad:
                with self.subTest(data=data), self.assertRaises(ValueError):
                    rules.load_ruleset(self.write(directory, data))

    def test_status_shift_needs_a_clean_control_and_is_not_a_change(self):
        clean = {"status": 200, "result": "no_block_signal"}
        codes = lambda row, base: {s.code for s in rules.comparison_signals(row, base)[1]}  # noqa: E731
        self.assertIn("status_shift", codes({"status": 403}, clean))
        self.assertNotIn("status_shift", codes({"status": 200}, clean))
        self.assertNotIn("status_shift", codes({"status": None}, clean))
        self.assertNotIn("status_shift", codes({"status": 200}, {"status": 403, "result": "ambiguous"}))
        row = {"phase": "probe", "category": "c", "name": "n", "method": "GET+Query", "status": "403"}
        before, after = {**row, "signals": "auth_challenge"}, {**row, "signals": "auth_challenge;status_shift"}
        self.assertEqual(diff_runs([before], [after])["changed"], [])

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


class WorkflowTests(FixtureCase):
    def test_schedule_matches_the_real_request_order(self):
        from firestorm.packs import load_pack

        corpus = load_pack("core")
        config = ScanConfig(self.url, interval=0, control_samples=2)
        steps = schedule(corpus, True, 2)
        rows = run_scan(config, corpus)["rows"]
        self.assertEqual(len(steps), 59 + 13)  # 13 control profiles, each sampled twice
        self.assertEqual(
            [(step["phase"], step["name"], step["method"]) for step in steps],
            [(row["phase"], row["name"], row["method"]) for row in rows],
        )

    def test_delivery_filter_limits_requests_and_controls(self):
        only = frozenset({"GET+Query"})
        config = ScanConfig(self.url, interval=0, only_deliveries=only)
        result = run_scan(config, CORPUS)
        self.assertEqual([row["method"] for row in result["rows"]], ["GET+Query", "GET+Query"])
        self.assertEqual(result["planned"], 2)
        self.assertEqual(result["stop_reason"], "completed")

    def test_filtered_out_input_is_not_reported_as_unsupported(self):
        corpus = {"lab": [{"name": "cookie", "value": "firestorm-marker", "method": "cookie"}]}
        result = run_scan(ScanConfig(self.url, interval=0, only_deliveries=frozenset({"POST+JSON"})), corpus)
        self.assertEqual(result["rows"], [])
        self.assertEqual(result["requests"], 0)

    def test_dry_run_sends_nothing_and_marks_budget(self):
        before = len(self.server.hits)
        code, out, _ = self.cli(
            "--url", self.url, "--pack", "reflection", "--max-requests", "4", "--dry-run", "--plain"
        )
        self.assertEqual(code, 0)
        self.assertIn("4 of 13 planned requests", out)
        self.assertIn("over budget", out)
        self.assertIn("No request was sent", out)
        self.assertEqual(len(self.server.hits), before)

    def test_probe_glob_and_delivery_flags(self):
        base = ["--url", self.url, "--pack", "reflection", "--dry-run", "--plain"]
        code, out, _ = self.cli(*base, "--probe", "cookie_*", "--probe", "header_*")
        self.assertEqual(code, 0)
        self.assertIn("4 of 4 planned", out)
        self.assertNotIn("inert_markup_marker", out)
        code, out, _ = self.cli(*base, "--delivery", "get+cookie")
        self.assertIn("2 of 2 planned", out)
        self.assertEqual(self.cli(*base, "--probe", "nothing*")[0], 2)
        self.assertEqual(self.cli(*base, "--delivery", "PUT+Query")[0], 2)
        self.assertEqual(self.cli(*base, "--probe", "cookie_*", "--delivery", "POST+XML")[0], 2)

    def test_notable_rows(self):
        quiet = {"phase": "probe", "result": "no_block_signal", "comparison": "same_sample", "signals": ""}
        self.assertFalse(is_notable(quiet))
        self.assertTrue(is_notable({**quiet, "signals": "reflected"}))
        self.assertTrue(is_notable({**quiet, "comparison": "different_sample"}))
        self.assertTrue(is_notable({**quiet, "result": "ambiguous"}))
        self.assertFalse(is_notable({"phase": "baseline", "result": "no_block_signal", "comparison": "control"}))
        self.assertTrue(is_notable({"phase": "baseline", "result": "ambiguous"}))

    def test_table_modes(self):
        base = ["--url", self.url, "--pack", "demo", "--max-requests", "9", "--interval", "0", "--no-csv"]
        _, everything, _ = self.cli(*base, "--plain")
        _, notable, _ = self.cli(*base, "--plain", "--table", "notable")
        _, nothing, _ = self.cli(*base, "--plain", "--table", "none")
        self.assertIn("same sample", everything)
        self.assertNotIn("same sample", notable)
        self.assertIn("different status", notable)
        self.assertIn("6 unremarkable rows hidden", notable)
        self.assertNotIn("different status", nothing)
        self.assertIn("9 rows hidden", nothing)

    def test_markdown_report_escapes_and_omits_bodies(self):
        corpus = {"lab": [{"name": "pipe|name`x", "value": "firestormSECRETVALUE"}]}
        config = ScanConfig(self.url + "echo", interval=0)
        outcome = run_scan(config, corpus)
        text = markdown_report(config, outcome, diff_runs([], outcome["rows"]))
        self.assertIn("pipe\\|name'x", text)
        self.assertNotIn("SECRETVALUE", text)
        self.assertIn("**Unconfirmed.**", text)
        self.assertIn("not in previous run", text)

    def test_fail_on_change_exit_codes(self):
        with tempfile.TemporaryDirectory() as directory:
            results, summary = str(Path(directory) / "run.csv"), Path(directory) / "run.md"
            args = ["--pack", "reflection", "--interval", "0", "--csv", results, "--plain", "--table", "none"]
            self.assertEqual(self.cli("--url", self.url, *args)[0], 0)
            compare = ["--compare", results, "--fail-on-change", "--markdown", str(summary)]
            self.assertEqual(self.cli("--url", self.url, *args, *compare)[0], 0)
            self.assertEqual(self.cli("--url", self.url + "deny", *args, *compare)[0], 3)
            self.assertIn("## Changes since the previous run", summary.read_text(encoding="utf-8"))
        code, _, err = self.cli("--url", self.url, "--fail-on-change")
        self.assertEqual(code, 2)
        self.assertIn("--compare", err)


class LargeRunAndProfileTests(FixtureCase):
    def profile(self, directory, data):
        path = Path(directory) / "profile.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return str(path)

    def test_sparkline_is_bounded_and_keeps_peaks(self):
        from firestorm.terminal_ui import SPARK_WIDTH, _buckets, _sparkline

        values = [1] * 500
        values[250] = 90
        self.assertLessEqual(len(_sparkline(values)), SPARK_WIDTH)
        self.assertEqual(max(_buckets(values)), 90)
        self.assertEqual(_buckets([3, 1, 2]), [3, 1, 2])
        self.assertEqual(_sparkline([]), "")

    def test_large_run_report_fits_the_terminal_and_trims_the_table(self):
        from rich.console import Console

        from firestorm.terminal_ui import report

        row = {"phase": "probe", "category": "c", "method": "GET+Query", "status": 200, "elapsed_ms": 2}
        row.update(result="no_block_signal", comparison="same_sample", signals="")
        rows = [{**row, "id": index, "name": f"probe_{index}"} for index in range(1, 401)]
        rows[9].update(result="ambiguous", status=403, comparison="different_sample")
        console = Console(width=100, record=True, color_system=None)
        with contextlib.redirect_stdout(io.StringIO()):
            report(console, rows, table="auto")
        lines = console.export_text().splitlines()
        self.assertLessEqual(max(len(line) for line in lines), 100)
        self.assertLess(len(lines), 60)
        text = "\n".join(lines)
        self.assertIn("probe_10", text)
        self.assertIn("399 unremarkable rows hidden", text)
        self.assertIn("automatic above 150 rows", text)
        self.assertIn("PEAK PER BUCKET", text)

    def test_small_run_prints_every_row_by_default(self):
        code, out, _ = self.cli("--url", self.url, "--pack", "reflection", "--interval", "0", "--no-csv", "--plain")
        self.assertEqual(code, 0)
        self.assertNotIn("rows hidden", out)
        self.assertIn("same sample", out)

    def test_profile_supplies_defaults_and_command_line_wins(self):
        with tempfile.TemporaryDirectory() as directory:
            data = {"url": self.url, "pack": "reflection", "max-requests": 40, "block_status": [403, 418]}
            data.update(delivery=["GET+Query"], no_csv=True, plain=True)
            path = self.profile(directory, data)
            args = main.parse_args(["--profile", path, "--max-requests", "5"])
            self.assertEqual((args.url, args.pack, args.max_requests), (self.url, "reflection", 5))
            self.assertEqual(args.block_status, {403, 418})
            self.assertEqual(args.delivery, frozenset({"GET+Query"}))
            code, out, _ = self.cli("--profile", path, "--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("3 of 3 planned", out)

    def test_profile_cannot_widen_scope_or_use_unknown_options(self):
        bad = [{"allow-remote": True}, {"profile": "x.json"}, {"nonsense": 1}, {"plain": "yes"}, ["url"]]
        bad += [{"url": None}, {"timeout": {"a": 1}}]
        with tempfile.TemporaryDirectory() as directory:
            for data in bad:
                with self.subTest(data=data):
                    code, _, err = self.cli("--profile", self.profile(directory, data), "--url", self.url)
                    self.assertEqual(code, 2)
                    self.assertIn("profile", err)
            remote = self.profile(directory, {"url": "http://example.invalid/"})
            code, _, err = self.cli("--profile", remote)
            self.assertEqual(code, 2)
            self.assertIn("--allow-remote", err)
            self.assertEqual(self.cli("--profile", str(Path(directory) / "missing.json"))[0], 2)

    def test_html_recording(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "run.html"
            code, _, _ = self.cli(
                "--url", self.url, "--pack", "reflection", "--interval", "0", "--no-csv",
                "--save-terminal", str(path),
            )
            html = path.read_text(encoding="utf-8")
        self.assertEqual(code, 0)
        self.assertIn("RUN SUMMARY", html)
        self.assertIn("<html", html.lower())
        self.assertNotIn("<script", html.lower())


class GroupAndTransportTests(FixtureCase):
    def test_group_labels(self):
        self.assertEqual([group_label(i) for i in (0, 25, 26, 27, 701, 702)], ["A", "Z", "AA", "AB", "ZZ", "AAA"])

    def test_rows_with_identical_responses_share_a_group(self):
        rows = run_scan(ScanConfig(self.url, interval=0), CORPUS)["rows"]
        self.assertEqual({row["response_group"] for row in rows}, {"A"})
        echo = run_scan(ScanConfig(self.url + "echo", interval=0), CORPUS)["rows"]
        self.assertEqual({row["response_group"] for row in echo if row["phase"] == "baseline"}, {"A"})
        self.assertEqual({row["response_group"] for row in echo if row["phase"] == "probe"}, {"B"})
        self.assertIn("response_group", csv_text(echo).splitlines()[0])

    def test_truncated_or_missing_samples_have_no_group(self):
        rows = [
            {"status": 200, "sample_sha256": "x", "body_truncated": True},
            {"status": None, "sample_sha256": None, "body_truncated": False},
            {"status": 200, "sample_sha256": "x", "body_truncated": False},
            {"status": 403, "sample_sha256": "x", "body_truncated": False},
        ]
        self.assertEqual(assign_response_groups(rows), 2)
        self.assertEqual([row["response_group"] for row in rows], [None, None, "A", "B"])

    def test_report_shows_groups(self):
        code, out, _ = self.cli(
            "--url", self.url + "echo", "--pack", "reflection", "--interval", "0", "--no-csv", "--plain"
        )
        self.assertEqual(code, 0)
        self.assertIn("RESPONSE GROUPS", out)

    def test_cache_age_is_a_signal_on_probe_and_control(self):
        rows = run_scan(ScanConfig(self.url + "cached", interval=0), CORPUS)["rows"]
        self.assertTrue(all("cache_hit" in row["signals"] for row in rows))
        self.assertNotIn("cache_hit", {s.code for s in rules.classify(200, "", headers={"age": "0"})[2]})
        self.assertNotIn("cache_hit", {s.code for s in rules.classify(200, "", headers={"age": "soon"})[2]})

    def test_transport_failures_are_named_without_a_cause(self):
        import requests

        cases = [
            (requests.exceptions.SSLError("bad certificate"), "tls_error"),
            (requests.exceptions.ReadTimeout("slow"), "timeout"),
            (requests.exceptions.ConnectTimeout("slow"), "timeout"),
            (requests.exceptions.ConnectionError("Connection reset by peer"), "connection_reset"),
            (requests.exceptions.ConnectionError("RemoteDisconnected('Remote end closed')"), "connection_reset"),
            (requests.exceptions.ConnectionError("Connection refused"), "connection_failed"),
        ]
        for exc, expected in cases:
            with self.subTest(expected=expected, exc=exc):
                self.assertEqual([signal.code for signal in transport_signal(exc)], [expected])
        self.assertEqual(transport_signal(ValueError("x")), ())

    def test_refused_connection_and_timeout_rows(self):
        refused = run_scan(ScanConfig("http://127.0.0.1:1/", interval=0, max_requests=1), CORPUS)["rows"][0]
        self.assertEqual((refused["result"], refused["signals"]), ("transport_error", "connection_failed"))
        self.assertIsNone(refused["response_group"])
        slow = run_scan(ScanConfig(self.url + "slow", timeout=0.05, interval=0, max_requests=1), CORPUS)
        self.assertEqual(slow["rows"][0]["signals"], "timeout")


class ImportNoteTests(FixtureCase):
    def test_unusable_and_duplicate_rows_are_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            only = Path(directory) / "only.txt"
            only.write_text("# comment\nlab|good|firestorm-one\nbroken line\nlab||x\n", encoding="utf-8")
            extra = Path(directory) / "extra.json"
            data = {"lab": [{"name": "good", "value": "x"}, {"name": "new", "value": "firestorm-two"}, 5]}
            extra.write_text(json.dumps(data), encoding="utf-8")
            code, out, err = self.cli(
                "--url", self.url, "--payloads-only", str(only), "--extra-payloads", str(extra),
                "--dry-run", "--plain",
            )
        self.assertEqual(code, 0)
        self.assertIn("2 unusable rows ignored", err)
        self.assertIn("1 inputs added, 1 dropped as duplicate or near-duplicate, 1 unusable rows ignored", err)
        self.assertIn("new", out)

    def test_clean_import_prints_no_note(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "only.csv"
            path.write_text("category,name,value\nlab,good,firestorm-one\n", encoding="utf-8")
            code, _, err = self.cli("--url", self.url, "--payloads-only", str(path), "--dry-run", "--plain")
        self.assertEqual((code, err), (0, ""))


class ReviewRegressionTests(FixtureCase):
    """Defects found by an independent review of 3.7.0."""

    def user_file(self, directory, name, text):
        path = Path(directory) / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    def test_markup_in_category_or_name_cannot_break_the_report(self):
        data = {"[/x]": [{"name": "[bold red]n[/]", "value": "firestorm-v", "header_name": "X-A"}]}
        with tempfile.TemporaryDirectory() as directory:
            path = self.user_file(directory, "cat.json", json.dumps(data))
            results = Path(directory) / "run.csv"
            code, out, err = self.cli(
                "--url", self.url, "--payloads-only", path, "--interval", "0", "--csv", str(results), "--plain"
            )
            saved = results.read_text(encoding="utf-8")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("[/x]", out)
        self.assertIn("[bold re", out)
        self.assertIn("[/x]", saved)

    def test_oversized_csv_fields_are_an_input_error_not_a_traceback(self):
        huge = "a" * 140000
        with tempfile.TemporaryDirectory() as directory:
            previous = self.user_file(directory, "prev.csv", f"name,method,result\n{huge},GET+Query,skipped\n")
            inputs = self.user_file(directory, "in.csv", f"category,name,value\nlab,n,{huge}\n")
            for extra in (["--compare", previous], ["--payloads-only", inputs]):
                with self.subTest(extra=extra[0]):
                    code, _, err = self.cli("--url", self.url, "--interval", "0", "--no-csv", "--plain", *extra)
                    self.assertEqual(code, 2)
                    self.assertIn("Input/output error", err)

    def test_user_content_type_probe_gets_a_neutral_control(self):
        from firestorm.runner import CONTROL, neutral_delivery

        probe = {"headers": {"Content-Type": "text/evil"}}
        self.assertEqual(neutral_delivery(probe)["headers"]["Content-Type"], CONTROL)
        body = {"data": b"{}", "headers": {"Content-Type": "application/json"}}
        self.assertEqual(neutral_delivery(body)["headers"]["Content-Type"], "application/json")

    def test_run_ending_exactly_on_budget_is_completed(self):
        exact = run_scan(ScanConfig(self.url, interval=0, max_requests=6), CORPUS)
        short = run_scan(ScanConfig(self.url, interval=0, max_requests=5), CORPUS)
        self.assertEqual((exact["requests"], exact["stop_reason"]), (6, "completed"))
        self.assertEqual((short["requests"], short["stop_reason"]), (5, "budget_reached"))

    def test_abbreviated_options_are_rejected(self):
        code, _, err = self.cli("--prof", "x.json", "--url", self.url)
        self.assertEqual(code, 2)
        self.assertIn("unrecognized arguments", err)

    def test_command_line_target_and_csv_replace_the_profile(self):
        with tempfile.TemporaryDirectory() as directory:
            profile = {"url": "http://127.0.0.1:9/", "no-csv": True, "pack": "reflection"}
            path = self.user_file(directory, "p.json", json.dumps(profile))
            args = main.parse_args(["--profile", path, "--host", "127.0.0.1", "--port", "8080"])
            self.assertEqual(args.url, "http://127.0.0.1:8080/")
            args = main.parse_args(["--profile", path, "--csv", "out.csv"])
            self.assertEqual((args.no_csv, args.csv, args.url), (False, "out.csv", "http://127.0.0.1:9/"))

    def test_markdown_cells_neutralize_html_links_and_emphasis(self):
        name = "<img src=x onerror=alert(1)> [click](javascript:alert(1)) *b*"
        config = ScanConfig(self.url + "deny", interval=0, max_requests=2)
        outcome = run_scan(config, {"lab": [{"name": name, "value": "firestorm-marker"}]})
        text = markdown_report(config, outcome)
        self.assertNotIn("<img", text)
        self.assertNotIn("[click](", text)
        self.assertIn("&lt;img", text)
        self.assertIn("\\[click\\]", text)
        self.assertIn("\\*b\\*", text)

    def test_payload_files_tabs_bom_and_null_values(self):
        from firestorm.payload_io import _load_extra_payloads_file

        with tempfile.TemporaryDirectory() as directory:
            tsv = self.user_file(directory, "a.tsv", "lab\tpipe\ta | b\nlab|bar|value\n")
            self.assertEqual(
                [(item["name"], item["value"]) for item in _load_extra_payloads_file(tsv)["lab"]],
                [("pipe", "a | b"), ("bar", "value")],
            )
            bom = self.user_file(directory, "b.csv", "\ufeffcategory,name,value\nlab,n,v\n")
            self.assertEqual(len(_load_extra_payloads_file(bom)["lab"]), 1)
            stats = {}
            data = {"lab": [{"name": "a", "value": None}, {"name": None, "value": "x"}, {"name": "d", "value": {}}]}
            data["lab"].append({"name": "ok", "value": 7})
            nulls = self.user_file(directory, "c.json", "\ufeff" + json.dumps(data))
            loaded = _load_extra_payloads_file(nulls, stats)
            self.assertEqual([(item["name"], item["value"]) for item in loaded["lab"]], [("ok", "7")])
            self.assertEqual(stats["ignored"], 3)

    def test_vendor_hint_needs_a_whole_word_and_is_not_notable(self):
        codes = lambda body: {signal.code for signal in rules.classify(200, body)[2]}  # noqa: E731
        self.assertNotIn("vendor_string", codes("color: #f5f5f5; id=af5b"))
        self.assertIn("vendor_string", codes("served by F5 big-ip"))
        quiet = {"phase": "probe", "result": "no_block_signal", "comparison": "same_sample"}
        self.assertFalse(is_notable({**quiet, "signals": "vendor_string"}))
        self.assertTrue(is_notable({**quiet, "signals": "vendor_string;reflected"}))

    def test_same_status_controls_with_different_bodies_stay_usable(self):
        samples = [
            {"status": 200, "body_truncated": False, "_body": "aaaaaaaaaa"},
            {"status": 200, "body_truncated": False, "_body": "zzzzzzzzzz"},
        ]
        self.assertEqual(control_stability(samples), 0.0)
        self.assertEqual(rules.divergence_threshold(stability=0.0), 0.0)

    def test_callbacks_never_receive_body_samples(self):
        seen = []
        run_scan(ScanConfig(self.url + "echo", interval=0), CORPUS, on_row=lambda row, _: seen.append(row))
        self.assertTrue(seen)
        self.assertTrue(all(not key.startswith("_") for row in seen for key in row))

    def test_unpaired_controls_are_counted_not_reported(self):
        first = run_scan(ScanConfig(self.url, interval=0), CORPUS)["rows"]
        previous = list(csv.DictReader(io.StringIO(csv_text(first))))
        second = run_scan(ScanConfig(self.url, interval=0, control_samples=2), CORPUS)["rows"]
        changes = diff_runs(previous, second)
        self.assertEqual((changes["changed"], changes["added"], changes["removed"]), ([], [], []))
        self.assertEqual(changes["controls_unpaired"], 3)


class ExpectationTests(FixtureCase):
    def write(self, directory, data, name="expect.json"):
        path = Path(directory) / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return str(path)

    def test_met_unmet_and_unmatched_rules(self):
        rows = run_scan(ScanConfig(self.url + "deny", interval=0), CORPUS)["rows"]
        with tempfile.TemporaryDirectory() as directory:
            data = [
                {"probe": "mark*", "status": [403], "signals": ["auth_challenge"]},
                {"probe": "marker", "delivery": "get+query", "result": "block_signal", "not_signals": "auth_challenge"},
                {"probe": "absent_*", "result": "skipped"},
                {"probe": "*", "category": "other", "status": 200},
            ]
            checks = evaluate(load_expectations(self.write(directory, data)), rows)
        self.assertEqual((checks["rules"], checks["met"], len(checks["unmet"])), (4, 3, 1))
        self.assertEqual([rule["index"] for rule in checks["unmatched"]], [3, 4])
        self.assertEqual(checks["unmet"][0]["observed"], "result ambiguous; has auth_challenge")
        marks = {row["method"]: row["expectation"] for row in rows if row["phase"] == "probe"}
        self.assertEqual(marks, {"GET+Query": "unmet", "POST+Form": "met", "POST+JSON": "met"})
        self.assertTrue(all(row["expectation"] is None for row in rows if row["phase"] == "baseline"))
        self.assertTrue(has_unmet(checks))
        self.assertFalse(has_unmet(None))

    def test_invalid_expectation_files_are_rejected(self):
        bad = (
            {},
            [],
            [{"probe": "x"}],
            [{"result": "block_signal"}],
            [{"probe": "x", "result": "blocked"}],
            [{"probe": "x", "status": "403"}],
            [{"probe": "x", "status": True}],
            [{"probe": "x", "status": 99}],
            [{"probe": "x", "signals": ["bad code!"]}],
            [{"probe": "x", "delivery": "PUT", "status": 200}],
            [{"probe": "x", "status": 200, "extra": 1}],
            [{"probe": "x", "comparison": "control"}],
            [{"probe": "x", "result": []}],
            ["text"],
        )
        with tempfile.TemporaryDirectory() as directory:
            for data in bad:
                with self.subTest(data=data), self.assertRaises(ValueError):
                    load_expectations(self.write(directory, data))

    def test_cli_exit_codes_and_exports(self):
        with tempfile.TemporaryDirectory() as directory:
            met = self.write(directory, {"expectations": [{"probe": "*", "status": 403, "note": "lab denies"}]})
            base = ["--url", self.url + "deny", "--pack", "reflection", "--interval", "0", "--plain", "--no-csv"]
            code, out, _ = self.cli(*base, "--expect", met, "--table", "none")
            self.assertEqual(code, 0)
            self.assertIn("met 8   ·   unmet 0", out)
            unmet = self.write(directory, [{"probe": "cookie_*", "status": 200}, {"probe": "nothing", "status": 200}], "u.json")
            saved, report_json = Path(directory) / "r.csv", Path(directory) / "r.json"
            args = ["--expect", unmet, "--json", str(report_json), "--markdown", str(Path(directory) / "r.md")]
            code, out, _ = self.cli(*base[:-1], "--csv", str(saved), *args, "--html", str(Path(directory) / "r.html"))
            self.assertEqual(code, 4)
            self.assertIn("no row to check", out)
            data = json.loads(report_json.read_text(encoding="utf-8"))["expectations"]
            self.assertEqual((data["met"], len(data["unmet"]), len(data["unmatched"])), (0, 1, 1))
            self.assertEqual(data["unmet"][0]["observed"], "HTTP 403")
            self.assertIn("## Expectations", (Path(directory) / "r.md").read_text(encoding="utf-8"))
            self.assertIn("<h2>Expectations</h2>", (Path(directory) / "r.html").read_text(encoding="utf-8"))
            marks = [row["expectation"] for row in csv.DictReader(io.StringIO(saved.read_text(encoding="utf-8")))]
            self.assertEqual(marks.count("unmet"), 1)
            # The same check works later, on the saved file, without sending anything.
            hits = len(self.server.hits)
            self.assertEqual(self.cli("--from-csv", str(saved), "--expect", unmet, "--plain")[0], 4)
            self.assertEqual(self.cli("--from-csv", str(saved), "--expect", met, "--plain")[0], 0)
            self.assertEqual(len(self.server.hits), hits)

    def test_bad_expectations_stop_before_any_request(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write(directory, [{"probe": "x"}])
            hits = len(self.server.hits)
            code, _, err = self.cli("--url", self.url, "--expect", path, "--plain", "--no-csv")
        self.assertEqual(code, 2)
        self.assertIn("expectations: entry 1", err)
        self.assertEqual(len(self.server.hits), hits)

    def test_shipped_example_is_met_by_the_demo(self):
        code, out, _ = self.cli("--demo", "--plain", "--table", "none", "--expect", "examples/expectations.example.json")
        self.assertEqual(code, 1)  # the demo pack ends on HTTP 429 by design
        self.assertIn("unmet 0   ·   rules without a matching row 0", out)


class RepeatTests(FixtureCase):
    def test_repeat_counts_agreement_and_spends_budget(self):
        result = run_scan(ScanConfig(self.url, interval=0, repeat=3), CORPUS)
        probes = [row for row in result["rows"] if row["phase"] == "probe"]
        self.assertEqual({(row["attempts"], row["attempts_agree"]) for row in probes}, {(3, 3)})
        self.assertTrue(all("inconsistent" not in (row["signals"] or "") for row in probes))
        self.assertEqual(result["requests"], 3 + 3 * 3)
        self.assertEqual((result["planned"], result["stop_reason"]), (12, "completed"))
        self.assertEqual(len(result["rows"]), 6)
        self.assertTrue(all(row["attempts"] is None for row in result["rows"] if row["phase"] == "baseline"))

    def test_disagreeing_attempts_raise_the_inconsistent_signal(self):
        result = run_scan(ScanConfig(self.url + "flaky", interval=0, repeat=3), CORPUS)
        probes = [row for row in result["rows"] if row["phase"] == "probe"]
        self.assertTrue(probes)
        for row in probes:
            self.assertEqual(row["attempts"], 3)
            self.assertLess(row["attempts_agree"], 3)
            self.assertIn("inconsistent", row["signals"].split(";"))
            self.assertTrue(is_notable(row))

    def test_repeats_stop_at_the_budget_and_plan_matches(self):
        config = ScanConfig(self.url, interval=0, repeat=3, max_requests=5)
        result = run_scan(config, CORPUS)
        probes = [row for row in result["rows"] if row["phase"] == "probe"]
        self.assertEqual((result["requests"], result["stop_reason"]), (5, "budget_reached"))
        self.assertEqual([row["attempts"] for row in probes], [3])
        steps = schedule(CORPUS, repeat=3)
        self.assertEqual([step.get("attempt") for step in steps[:4]], [None, 1, 2, 3])
        self.assertEqual(planned_requests(CORPUS, repeat=3), 12)

    def test_repeat_option_is_validated_and_shown_in_the_plan(self):
        self.assertEqual(self.cli("--url", self.url, "--repeat", "6")[0], 2)
        hits = len(self.server.hits)
        code, out, _ = self.cli("--url", self.url, "--pack", "reflection", "--repeat", "2", "--dry-run", "--plain")
        self.assertEqual(code, 0)
        self.assertIn("repeat 2", out)
        self.assertEqual(len(self.server.hits), hits)

    def test_without_repeat_the_new_columns_stay_empty(self):
        rows = run_scan(ScanConfig(self.url, interval=0), CORPUS)["rows"]
        self.assertTrue(all(row["attempts"] is None and row["attempts_agree"] is None for row in rows))
        self.assertTrue(csv_text(rows).splitlines()[0].endswith("response_group,attempts,attempts_agree,expectation"))


class TrendTests(FixtureCase):
    def runs(self, directory):
        paths = []
        for index, status in enumerate(("403", "499", "403"), 1):
            path = str(Path(directory) / f"run{index}.csv")
            self.cli("--url", self.url + "deny", "--pack", "reflection", "--interval", "0", "--csv", path,
                     "--plain", "--table", "none", "--block-status", status)
            paths.append(path)
        return paths

    def test_trend_lists_deliveries_that_changed_and_sends_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = self.runs(directory)
            hits, report_json = len(self.server.hits), Path(directory) / "t.json"
            code, out, err = self.cli("--trend", *paths, "--plain", "--json", str(report_json))
            data = json.loads(report_json.read_text(encoding="utf-8"))
            gate = self.cli("--trend", *paths, "--plain", "--fail-on-change")[0]
            same = self.cli("--trend", paths[0], paths[0], "--plain", "--fail-on-change")
        self.assertEqual((code, err, gate, same[0]), (0, "", 3, 0))
        self.assertEqual(len(self.server.hits), hits)
        self.assertIn("deliveries that changed: 8", out)
        self.assertIn("⚑403", out)
        self.assertIn("?403", out)
        self.assertIn("Every delivery kept its status and result", same[1])
        self.assertEqual(len(data["changing_deliveries"]), 8)
        self.assertEqual(data["changing_deliveries"][0]["transitions"], 2)
        self.assertEqual([run["label"] for run in data["runs"]], ["run1.csv", "run2.csv", "run3.csv"])

    def test_trend_marks_missing_deliveries_and_orders_by_transitions(self):
        row = {"phase": "probe", "category": "c", "method": "GET+Query"}
        first = [{**row, "name": "a", "status": 200, "result": "no_block_signal"}]
        second = [{**row, "name": "a", "status": 403, "result": "ambiguous"},
                  {**row, "name": "b", "status": 200, "result": "no_block_signal"}]
        trend = build_trend([("1", first), ("2", second), ("3", first)])
        self.assertEqual([(item["name"], item["transitions"]) for item in trend["flips"]], [("a", 2), ("b", 2)])
        self.assertEqual(trend["flips"][1]["states"], [None, ("200", "no_block_signal"), None])
        self.assertEqual(trend["stable"], 0)

    def test_trend_argument_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = self.runs(directory)[:2]
            self.assertEqual(self.cli("--trend", paths[0])[0], 2)
            self.assertEqual(self.cli("--trend", *paths, "--url", self.url)[0], 2)
            self.assertEqual(self.cli("--trend", *paths, "--html", "x.html")[0], 2)
            self.assertEqual(self.cli("--trend", paths[0], "README.md", "--plain")[0], 2)
            self.assertEqual(self.cli("--trend", *[paths[0]] * 21)[0], 2)


class HeadlineAndQuietTests(FixtureCase):
    def test_headline_counts_and_wording(self):
        row = {"phase": "probe", "result": "no_block_signal", "comparison": "same_sample"}
        self.assertEqual(headline([]), "No probe was sent, so there is nothing to compare.")
        self.assertEqual(headline([{**row, "result": "skipped"}]), "No probe was sent, so there is nothing to compare.")
        self.assertEqual(
            headline([row]),
            "0 of 1 compared probe row got a different response than its neutral control. "
            "These are observations; nothing is confirmed.",
        )
        rows = [row, {**row, "comparison": "different_sample", "result": "block_signal"},
                {**row, "comparison": "unavailable", "result": "server_error"},
                {"phase": "baseline", "result": "block_signal", "comparison": "control"}]
        self.assertEqual(
            headline(rows),
            "1 of 2 compared probe rows got a different response than their neutral control; "
            "1 could not be compared; 1 carries a block signal; 1 ended in an error or rate limit. "
            "These are observations; nothing is confirmed.",
        )
        self.assertIn("could not be compared", headline([{**row, "comparison": "baseline_inconclusive"}]))

    def test_quiet_prints_the_headline_and_still_writes_exports(self):
        with tempfile.TemporaryDirectory() as directory:
            saved = Path(directory) / "r.csv"
            code, out, _ = self.cli("--url", self.url + "echo", "--pack", "reflection", "--interval", "0",
                                    "--plain", "--quiet", "--csv", str(saved))
            rows = saved.read_text(encoding="utf-8").count("\n") - 1
            full = self.cli("--from-csv", str(saved), "--plain")[1]
        self.assertEqual((code, rows), (0, 13))
        self.assertIn("nothing is confirmed", out)
        self.assertIn("--quiet", out)
        self.assertNotIn("RUN SUMMARY", out)
        self.assertNotIn("EVIDENCE BOUNDARY", out)
        self.assertIn("RUN SUMMARY", full)
        self.assertIn("nothing is confirmed", full)

    def test_rows_show_repeat_agreement_and_unmet_expectations(self):
        with tempfile.TemporaryDirectory() as directory:
            expect = Path(directory) / "e.json"
            expect.write_text(json.dumps([{"probe": "*", "status": 200}]), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                os.environ["COLUMNS"] = "140"
                try:
                    main.main(["--url", self.url + "flaky", "--pack", "reflection", "--interval", "0", "--plain",
                               "--no-csv", "--repeat", "2", "--expect", str(expect), "--delivery", "GET+Cookie"])
                finally:
                    del os.environ["COLUMNS"]
        self.assertIn("1/2 agree", out.getvalue())
        self.assertIn("inconsistent", out.getvalue())


class CompletionTests(unittest.TestCase):
    def script(self, shell):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as raised:
            main.main(["--completion", shell])
        self.assertEqual(raised.exception.code, 0)
        return out.getvalue()

    def test_scripts_list_every_long_option(self):
        bash, zsh, fish = (self.script(shell) for shell in ("bash", "zsh", "fish"))
        for option in ("--url", "--expect", "--from-csv", "--trend", "--html", "--allow-remote"):
            self.assertIn(option, bash)
            self.assertIn(f"-l {option[2:]} ", fish)
        self.assertIn("complete -o filenames -F _firestorm firestorm", bash)
        self.assertIn("auto all notable none", bash)
        self.assertTrue(zsh.startswith("autoload -U +X bashcompinit"))
        self.assertIn("-x -a 'bash zsh fish'", fish)

    @unittest.skipUnless(os.path.exists("/bin/bash"), "bash not available")
    def test_bash_script_is_valid_and_completes(self):
        command = self.script("bash") + '\nCOMP_WORDS=(firestorm --ta); COMP_CWORD=1; _firestorm; echo "${COMPREPLY[*]}"\n'
        command += 'COMP_WORDS=(firestorm --table n); COMP_CWORD=2; _firestorm; echo "${COMPREPLY[*]}"\n'
        run = subprocess.run(["/bin/bash", "-c", command], capture_output=True, text=True, check=False, timeout=20)
        self.assertEqual((run.returncode, run.stderr), (0, ""))
        self.assertEqual(run.stdout.split("\n")[:2], ["--table", "notable none"])


class DashboardStateTests(FixtureCase):
    def test_dashboard_tracks_signals_latency_and_differences(self):
        from rich.console import Console

        from firestorm.terminal_ui import LiveDashboard

        console = Console(width=110, height=40, force_terminal=True, color_system=None, file=io.StringIO())
        config = ScanConfig(self.url + "deny", interval=0, block_status={403})
        dashboard = LiveDashboard(console, config, 6)
        run_scan(ScanConfig(self.url, interval=0), CORPUS, on_row=dashboard.update)
        run_scan(ScanConfig(self.url + "echo", interval=0), CORPUS, on_row=dashboard.update)
        console.print(dashboard._render())
        frame = console.file.getvalue()
        self.assertEqual((dashboard.compared, dashboard.differing), (6, 3))
        self.assertEqual(dashboard.signals["reflected"], 3)
        self.assertEqual(len(dashboard.latency), 6)
        self.assertIn("differs from control", frame)
        self.assertIn("3/6", frame)
        self.assertIn("● reflected", frame)


class ExplainTests(FixtureCase):
    def test_explain_describes_a_row_live_and_offline(self):
        with tempfile.TemporaryDirectory() as directory:
            saved = str(Path(directory) / "r.csv")
            code, out, _ = self.cli("--url", self.url + "deny", "--pack", "reflection", "--interval", "0", "--plain",
                                    "--quiet", "--csv", saved, "--explain", "2", "--explain", "1", "--explain", "99")
            offline = self.cli("--from-csv", saved, "--plain", "--quiet", "--explain", "2")[1]
        self.assertEqual(code, 0)
        for text in ("ROW 2 EXPLAINED", "inert_markup_marker", "auth challenge", "HTTP 401/403/406",
                     "control inconclusive", "same status and body sample as 12 other rows",
                     "ROW 1 EXPLAINED", "neutral control", "--explain 99: no row with that number (1-13)"):
            self.assertIn(text, out)
        self.assertIn("ROW 2 EXPLAINED", offline)

    def test_offline_explanation_does_not_claim_default_thresholds(self):
        from rich.console import Console

        from firestorm.terminal_ui import explain_panel

        row = {"id": 1, "phase": "probe", "name": "n", "result": "no_block_signal", "signals": "body_divergence;watch_x"}
        console = Console(width=200, color_system=None, file=io.StringIO())
        console.print(explain_panel([row], 1, offline=True))
        console.print(explain_panel([row], 1))
        text = console.file.getvalue()
        self.assertIn("the divergence ratio the run used", text)
        self.assertIn("below 0.90", text)
        self.assertIn("watch_phrases", text)
        self.assertIsNone(explain_panel([row], 2))


class TimeLimitTests(FixtureCase):
    def test_time_limit_stops_between_requests(self):
        config = ScanConfig(self.url, interval=0.2, max_time=0.3)
        result = run_scan(config, {"lab": [{"name": f"m{i}", "value": f"firestorm-{i}"} for i in range(6)]})
        self.assertEqual(result["stop_reason"], "time_limit_reached")
        self.assertLess(result["requests"], result["planned"])
        self.assertLess(result["elapsed_seconds"], 1.5)
        self.assertTrue(all(row["result"] != "skipped" for row in result["rows"]))

    def test_generous_limit_completes_and_bad_values_are_rejected(self):
        self.assertEqual(run_scan(ScanConfig(self.url, interval=0, max_time=60), CORPUS)["stop_reason"], "completed")
        for value in ("0", "-1", "nan", "inf"):
            with self.subTest(value=value):
                self.assertEqual(self.cli("--url", self.url, "--max-time", value)[0], 2)


class HtmlAndOfflineTests(FixtureCase):
    def demo_run(self, directory, name, *extra):
        path = str(Path(directory) / name)
        self.cli("--url", self.url + "deny", "--pack", "reflection", "--interval", "0", "--csv", path,
                 "--plain", "--table", "none", *extra)
        return path

    def test_html_report_is_self_contained_and_escaped(self):
        name = '<script>alert(1)</script>"><img src=x onerror=1>'
        config = ScanConfig(self.url + 'echo?"><b>', interval=0)
        outcome = run_scan(config, {"<i>cat</i>": [{"name": name, "value": "firestorm-secret-body-marker"}]})
        page = html_report(config, outcome, diff_runs([], outcome["rows"]))
        self.assertTrue(page.startswith("<!doctype html>"))
        self.assertIn("default-src 'none'; style-src 'unsafe-inline'", page)
        for forbidden in ("<script", "<img", "<i>cat", "onerror=1>", "javascript:", "http-equiv=\"refresh"):
            self.assertNotIn(forbidden, page)
        self.assertNotIn(" src=", page.replace("img src=x", ""))
        self.assertNotIn(" href=", page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", page)
        self.assertIn("UNCONFIRMED", page)
        self.assertIn("not in previous run", page)
        self.assertNotIn("firestorm-secret-body-marker", page)
        self.assertNotIn("_body", page)

    def test_html_option_writes_the_report(self):
        with tempfile.TemporaryDirectory() as directory:
            page = Path(directory) / "r.html"
            self.demo_run(directory, "a.csv", "--html", str(page))
            text = page.read_text(encoding="utf-8")
        self.assertIn('id="f-notable" checked', text)
        self.assertIn('id="f-ambiguous"', text)
        self.assertNotIn('id="f-block_signal"', text)
        self.assertIn("<svg", text)
        self.assertIn("Latency", text)
        self.assertIn("Coverage matrix", text)
        self.assertIn("auth challenge", text)

    def test_from_csv_renders_the_same_rows_and_sends_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            saved = self.demo_run(directory, "a.csv")
            hits = len(self.server.hits)
            again, report_json = str(Path(directory) / "b.csv"), Path(directory) / "r.json"
            code, out, err = self.cli("--from-csv", saved, "--csv", again, "--json", str(report_json),
                                      "--html", str(Path(directory) / "r.html"), "--plain")
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(len(self.server.hits), hits)
            self.assertIn("nothing sent", out)
            self.assertEqual(Path(saved).read_text(encoding="utf-8"), Path(again).read_text(encoding="utf-8"))
            self.assertEqual(json.loads(report_json.read_text(encoding="utf-8"))["source"], "results_csv")
            self.assertIn("nothing was sent", (Path(directory) / "r.html").read_text(encoding="utf-8"))

    def test_from_csv_compares_two_saved_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            before = self.demo_run(directory, "a.csv")
            after = self.demo_run(directory, "b.csv", "--block-status", "403")
            report_md = Path(directory) / "r.md"
            same = self.cli("--from-csv", before, "--compare", before, "--fail-on-change", "--plain")
            code, out, _ = self.cli("--from-csv", after, "--compare", before, "--fail-on-change",
                                    "--markdown", str(report_md), "--plain", "--table", "none")
            self.assertEqual(same[0], 0)
            self.assertEqual(code, 3)
            self.assertIn("CHANGES SINCE PREVIOUS RUN", out)
            self.assertIn("nothing was sent", report_md.read_text(encoding="utf-8"))

    def test_from_csv_rejects_targets_and_bad_files(self):
        with tempfile.TemporaryDirectory() as directory:
            saved = self.demo_run(directory, "a.csv")
            for extra in (["--url", self.url], ["--demo"], ["--dry-run"], ["--fail-on-change"]):
                with self.subTest(extra=extra):
                    self.assertEqual(self.cli("--from-csv", saved, *extra)[0], 2)
            bad = {
                "number.csv": "name,method,result,status\nn,GET+Query,no_block_signal,abc\n",
                "result.csv": "name,method,result\nn,GET+Query,[bold]pwned\n",
                "nan.csv": "name,method,result,similarity\nn,GET+Query,skipped,nan\n",
                "empty.csv": "name,method,result\n",
                "other.csv": "a,b\n1,2\n",
            }
            for name, text in bad.items():
                with self.subTest(name=name):
                    path = Path(directory) / name
                    path.write_text(text, encoding="utf-8")
                    code, _, err = self.cli("--from-csv", str(path), "--plain")
                    self.assertEqual(code, 2)
                    self.assertIn("Input/output error", err)

    def test_older_csv_without_newer_columns_still_renders(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "old.csv"
            path.write_text("name,method,result,status\n[/x],GET+Query,block_signal,403\n", encoding="utf-8")
            code, out, err = self.cli("--from-csv", str(path), "--plain")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("[/x]", out)


class SecondReviewTests(FixtureCase):
    """Defects found by an independent review of 3.9.0."""

    def saved(self, directory, text, name="r.csv"):
        path = Path(directory) / name
        path.write_text(text, encoding="utf-8")
        return str(path)

    def test_wide_saved_file_keeps_the_matrix_bounded(self):
        lines = ["name,method,result,category"]
        lines += [f"n{i},M{i},no_block_signal,c{i}" for i in range(1500)]
        with tempfile.TemporaryDirectory() as directory:
            page = Path(directory) / "r.html"
            started = time.monotonic()
            code, out, _ = self.cli("--from-csv", self.saved(directory, "\n".join(lines) + "\n"), "--plain",
                                    "--table", "none", "--html", str(page))
            size = page.stat().st_size
        self.assertEqual(code, 0)
        self.assertLess(time.monotonic() - started, 20)
        self.assertIn("more categories", out)
        self.assertLess(size, 3_000_000)

    def test_control_characters_never_reach_the_terminal_or_exports(self):
        text = "name,method,result,signals\nevil\x1b[2J\x1b]0;x\x07,GET+Query,block_signal,watch_\x1b[41mx\n"
        with tempfile.TemporaryDirectory() as directory:
            again = Path(directory) / "again.csv"
            code, out, _ = self.cli("--from-csv", self.saved(directory, text), "--plain", "--csv", str(again))
            self.assertEqual(code, 0)
            self.assertNotIn("\x1b", out)
            self.assertNotIn("\x07", out)
            self.assertNotIn("\x1b", again.read_text(encoding="utf-8"))
        rows = run_scan(ScanConfig(self.url, interval=0), {"c\x1b[31m": [{"name": "n\x1b[2J", "value": "v"}]})["rows"]
        self.assertTrue(all("\x1b" not in f"{row['category']}{row['name']}" for row in rows))
        self.assertTrue(all("\x1b" not in f"{step['category']}{step['name']}" for step in schedule({"c\x1b": [{"name": "\x1bn", "value": "v"}]})))

    def test_offline_report_does_not_print_default_thresholds_as_the_runs(self):
        text = "name,method,result,signals\nn,GET+Query,no_block_signal,body_divergence;latency_outlier;watch_fx\n"
        with tempfile.TemporaryDirectory() as directory:
            page = Path(directory) / "r.html"
            self.cli("--from-csv", self.saved(directory, text), "--plain", "--html", str(page))
            html = page.read_text(encoding="utf-8")
        self.assertNotIn("below 0.90", html)
        self.assertNotIn("300 ms", html)
        self.assertIn("the divergence ratio the run used", html)
        self.assertIn("watch_phrases in the run", html)

    def test_from_csv_rejects_options_that_only_shape_a_live_run(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.saved(directory, "name,method,result\nn,GET+Query,skipped\n")
            options = (["--category", "x"], ["--probe", "x"], ["--delivery", "GET+Query"], ["--pack", "legacy"],
                       ["--block-status", "403"], ["--no-baseline"], ["--repeat", "2"], ["--control-samples", "2"],
                       ["--max-requests", "5"], ["--timeout", "1"], ["--interval", "1"])
            for extra in options:
                with self.subTest(extra=extra):
                    code, _, err = self.cli("--from-csv", path, "--plain", *extra)
                    self.assertEqual(code, 2)
                    self.assertIn("applies only to a live run", err)
            self.assertEqual(self.cli("--from-csv", path, "--plain", "--table", "all")[0], 0)

    def test_saved_numbers_are_range_checked_and_errors_name_the_right_file(self):
        bad = {
            "status": "name,method,result,status\nn,GET+Query,skipped,-5\n",
            "elapsed_ms": "name,method,result,elapsed_ms\nn,GET+Query,skipped,-100\n",
            "similarity": "name,method,result,similarity\nn,GET+Query,skipped,1_0\n",
            "similarity ": "name,method,result,similarity\nn,GET+Query,skipped,2.5\n",
            "status ": "name,method,result,status\nn,GET+Query,skipped,٣٠٠\n",
            "id": "name,method,result,id\nn,GET+Query,skipped," + "9" * 400 + "\n",
        }
        with tempfile.TemporaryDirectory() as directory:
            for key, text in bad.items():
                with self.subTest(key=key):
                    code, _, err = self.cli("--from-csv", self.saved(directory, text), "--plain")
                    self.assertEqual(code, 2)
                    self.assertIn("results file line 2", err)
            code, _, err = self.cli("--from-csv", "README.md", "--plain")
            self.assertEqual(code, 2)
            self.assertIn("results file is not a Firestorm results CSV", err)
            self.assertNotIn("comparison", err)

    def test_csv_without_phase_column_still_separates_controls(self):
        text = "category,name,method,result\nbaseline,neutral_control,GET+Query,no_block_signal\nlab,n,GET+Query,no_block_signal\n"
        with tempfile.TemporaryDirectory() as directory:
            rows = load_results(self.saved(directory, text))
        self.assertEqual([row["phase"] for row in rows], ["baseline", "probe"])


class JUnitTests(FixtureCase):
    def test_junit_covers_run_expectations_and_changes(self):
        import xml.etree.ElementTree as ET

        with tempfile.TemporaryDirectory() as directory:
            before, report_xml = Path(directory) / "a.csv", Path(directory) / "j.xml"
            expect = Path(directory) / "e.json"
            expect.write_text(json.dumps([
                {"probe": "*", "status": 403},
                {"probe": "cookie_*", "result": "block_signal"},
                {"probe": "<absent>", "status": 200},
            ]), encoding="utf-8")
            base = ["--url", self.url + "deny", "--pack", "reflection", "--interval", "0", "--plain", "--table", "none"]
            self.cli(*base, "--csv", str(before), "--block-status", "403")
            code, out, _ = self.cli(*base, "--no-csv", "--compare", str(before), "--expect", str(expect),
                                    "--junit", str(report_xml))
            root = ET.parse(report_xml).getroot()
            offline = Path(directory) / "o.xml"
            self.cli("--from-csv", str(before), "--junit", str(offline), "--plain")
            skipped = ET.parse(offline).getroot().find("testsuite/testcase/skipped")
        self.assertEqual(code, 4)
        self.assertIn("JUnit XML saved", out)
        suites = {suite.get("name"): suite for suite in root}
        self.assertEqual(set(suites), {"firestorm.run", "firestorm.expectations", "firestorm.changes"})
        self.assertEqual((suites["firestorm.run"].get("errors"), suites["firestorm.run"].get("failures")), ("0", "0"))
        self.assertEqual((suites["firestorm.expectations"].get("tests"), suites["firestorm.expectations"].get("failures")), ("3", "2"))
        self.assertEqual(suites["firestorm.changes"].get("failures"), "13")
        self.assertIn("not a security pass", report_xml_text := ET.tostring(root, encoding="unicode"))
        self.assertNotIn("\x1b", report_xml_text)
        self.assertIsNotNone(skipped)

    def test_junit_marks_an_error_run(self):
        from firestorm.junit import junit_report

        config = ScanConfig(self.url + "error", interval=0)
        text = junit_report(config, run_scan(config, CORPUS))
        self.assertIn('errors="1"', text)
        self.assertIn("server_error", text)


class ThirdReviewTests(FixtureCase):
    """Defects found by an independent review of 3.10.0."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        import threading
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        seen = {}

        class Second(BaseHTTPRequestHandler):
            """Answers 200 first and an error on every later identical request."""

            def log_message(self, *_):
                pass

            def do_GET(self):
                seen[self.path] = seen.get(self.path, 0) + 1
                if seen[self.path] > 1 and self.path.startswith("/close"):
                    self.connection.close()
                    return
                status = 503 if seen[self.path] > 1 else 200
                self.send_response(status)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

        cls.flaky = ThreadingHTTPServer(("127.0.0.1", 0), Second)
        cls.flaky.daemon_threads = True
        cls.flaky_thread = threading.Thread(target=cls.flaky.serve_forever, daemon=True)
        cls.flaky_thread.start()
        cls.flaky_url = f"http://127.0.0.1:{cls.flaky.server_port}/"

    @classmethod
    def tearDownClass(cls):
        cls.flaky.shutdown()
        cls.flaky.server_close()
        cls.flaky_thread.join()
        super().tearDownClass()

    def write(self, directory, data, name="e.json"):
        path = Path(directory) / name
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
        return str(path)

    def test_error_on_a_later_attempt_is_recorded_and_fails_the_run(self):
        for path in ("error-later", "close-later"):
            with self.subTest(path=path), tempfile.TemporaryDirectory() as directory:
                report_xml = Path(directory) / "j.xml"
                code, _, _ = self.cli("--url", self.flaky_url + path, "--payloads-only",
                                      self.write(directory, {"lab": [{"name": "m", "value": "firestorm-m"}]}, "p.json"),
                                      "--delivery", "GET+Query", "--no-baseline", "--repeat", "2", "--interval", "0",
                                      "--plain", "--quiet", "--no-csv", "--junit", str(report_xml))
                self.assertEqual(code, 1)
                self.assertIn('errors="1"', report_xml.read_text(encoding="utf-8"))
        config = ScanConfig(self.flaky_url + "error-row", interval=0, repeat=2, baseline=False, only_deliveries={"GET+Query"})
        row = run_scan(config, CORPUS)["rows"][0]
        self.assertEqual((row["status"], row["attempts"], row["attempts_agree"]), (200, 2, 1))
        self.assertEqual(row["signals"].split(";"), ["inconsistent", "attempt_error"])

    def test_interrupt_during_repeats_keeps_the_first_observation(self):
        calls = []

        def interrupt(row, _):
            calls.append(row)

        from firestorm import runner

        original = runner.ProbeClient.observe

        def observe(client, *args, **kwargs):
            if client.count == 2:
                raise KeyboardInterrupt
            return original(client, *args, **kwargs)

        runner.ProbeClient.observe = observe
        try:
            result = run_scan(ScanConfig(self.url, interval=0, repeat=3), CORPUS, on_row=interrupt)
        finally:
            runner.ProbeClient.observe = original
        self.assertEqual(result["stop_reason"], "cancelled")
        self.assertEqual([row["phase"] for row in result["rows"]], ["baseline", "probe"])
        self.assertEqual((result["rows"][1]["attempts"], result["rows"][1]["status"]), (1, 200))

    def test_exact_budget_with_repeats_and_unsendable_inputs_is_completed(self):
        corpus = {"lab": [{"name": "bad", "value": "x\r\ny", "header_name": "X-A"},
                          {"name": "ok", "value": "firestorm-ok", "header_name": "X-A"}]}
        result = run_scan(ScanConfig(self.url, interval=0, repeat=2, max_requests=3), corpus)
        self.assertEqual((result["requests"], result["stop_reason"]), (3, "completed"))
        refused = run_scan(ScanConfig("http://127.0.0.1:1/", interval=0, repeat=2, max_requests=2, baseline=False,
                                      only_deliveries={"GET+Query"}), CORPUS)
        self.assertEqual(refused["stop_reason"], "completed")
        short = run_scan(ScanConfig(self.url, interval=0, repeat=2, max_requests=2), corpus)
        self.assertEqual(short["stop_reason"], "budget_reached")

    def test_time_limit_holds_after_the_pacing_wait(self):
        hits = len(self.server.hits)
        started = time.monotonic()
        result = run_scan(ScanConfig(self.url, interval=1.5, max_time=0.5), CORPUS)
        self.assertEqual((result["requests"], result["stop_reason"]), (1, "time_limit_reached"))
        self.assertEqual(len(self.server.hits) - hits, 1)
        self.assertLess(time.monotonic() - started, 1.4)
        self.assertTrue(all(row["result"] != "skipped" for row in result["rows"]))

    def test_expectations_match_formula_like_names_in_saved_files(self):
        corpus = {"lab": [{"name": "-1 OR marker", "value": "firestorm-a"}, {"name": "=sum", "value": "firestorm-b"}]}
        rules_ = [{"probe": "-1 OR marker", "status": 200}, {"probe": "=sum", "status": 200}]
        with tempfile.TemporaryDirectory() as directory:
            saved = Path(directory) / "r.csv"
            saved.write_text(csv_text(run_scan(ScanConfig(self.url, interval=0), corpus)["rows"]), encoding="utf-8")
            code, out, _ = self.cli("--from-csv", str(saved), "--expect", self.write(directory, rules_), "--plain", "--quiet")
        self.assertEqual(code, 0)
        self.assertIn("rules without a matching row 0", out)

    def test_expectation_files_reject_unprintable_text_typos_and_deep_nesting(self):
        bad = (
            '[{"probe":"sur\\ud800*","status":200}]',
            '[{"probe":"zz\\u001b[2Jq*","status":200}]',
            '[{"probe":"x","category":"c\\u0007","status":200}]',
            '[{"probe":"x","note":"n\\u001b","status":200}]',
            '[{"probe":"x","not_signals":["denial_txt_typo"]}]',
            "[" * 100000,
        )
        with tempfile.TemporaryDirectory() as directory:
            for index, text in enumerate(bad):
                with self.subTest(index=index):
                    hits = len(self.server.hits)
                    code, _, err = self.cli("--url", self.url, "--expect", self.write(directory, text), "--plain", "--no-csv")
                    self.assertEqual(code, 2)
                    self.assertIn("expectations", err)
                    self.assertEqual(len(self.server.hits), hits)
            ok = load_expectations(self.write(directory, [{"probe": "x", "signals": ["watch_lab_page", "reflected"]}]))
        self.assertEqual(ok[0]["signals"], ("watch_lab_page", "reflected"))

    def test_a_rule_can_expect_a_row_that_was_not_sent(self):
        rows = [{"phase": "probe", "name": "bad", "category": "lab", "method": "GET+Header", "result": "skipped"}]
        with tempfile.TemporaryDirectory() as directory:
            expects_skip = load_expectations(self.write(directory, [{"probe": "bad", "result": "skipped"}]))
            expects_ok = load_expectations(self.write(directory, [{"probe": "bad", "status": 200}]))
        self.assertEqual(evaluate(expects_skip, rows)["met"], 1)
        self.assertEqual(len(evaluate(expects_ok, rows)["unmatched"]), 1)

    def test_junit_distinguishes_cancelled_and_truncated_runs(self):
        from firestorm.junit import junit_report

        config = ScanConfig(self.url, interval=0)
        base = {"rows": [], "requests": 0, "planned": 0, "elapsed_seconds": 0.0}
        self.assertIn("<error", junit_report(config, {**base, "stop_reason": "cancelled"}))
        for reason in ("budget_reached", "time_limit_reached"):
            text = junit_report(config, {**base, "stop_reason": reason})
            self.assertIn("<skipped", text)
            self.assertNotIn("<error", text)
        self.assertNotIn("<skipped", junit_report(config, {**base, "stop_reason": "completed"}))

    def test_trend_rejects_other_options_and_never_overwrites_an_input(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for name in ("a.csv", "b.csv"):
                paths.append(str(Path(directory) / name))
                Path(paths[-1]).write_text("name,method,result\nn,GET+Query,skipped\n", encoding="utf-8")
            before = Path(paths[0]).read_text(encoding="utf-8")
            for extra in (["--quiet"], ["--csv", "x.csv"], ["--table", "none"], ["--category", "x"], ["--repeat", "2"],
                          ["--audit-payloads"], ["--rules", "r.json"], ["--json", paths[0]],
                          ["--save-terminal", paths[1]]):
                with self.subTest(extra=extra):
                    self.assertEqual(self.cli("--trend", *paths, "--plain", *extra)[0], 2)
            self.assertEqual(Path(paths[0]).read_text(encoding="utf-8"), before)
            self.assertEqual(self.cli("--from-csv", paths[0], "--html", paths[0], "--plain")[0], 2)
            self.assertEqual(Path(paths[0]).read_text(encoding="utf-8"), before)
            self.assertEqual(self.cli("--trend", *paths, "--plain")[0], 0)

    def test_dry_run_reads_expectations_and_comparison_first(self):
        with tempfile.TemporaryDirectory() as directory:
            bad = self.write(directory, [{"probe": "x"}])
            base = ["--url", self.url, "--pack", "reflection", "--dry-run", "--plain"]
            self.assertEqual(self.cli(*base, "--expect", bad)[0], 2)
            self.assertEqual(self.cli(*base, "--compare", str(Path(directory) / "missing.csv"))[0], 2)
            self.assertEqual(self.cli(*base)[0], 0)

    def test_small_wording_and_format_details(self):
        from firestorm.html_report import _ms

        self.assertEqual([_ms(value) for value in (2, 2.5, 1234567.8, 150.4)], ["2", "2.5", "1234568", "150"])
        row = {"phase": "probe", "category": "c", "name": "n", "method": "GET+Query", "result": "no_block_signal"}
        trend = build_trend([("old", [row]), ("new", [{**row, "status": 200}])])
        self.assertEqual((trend["flips"], trend["stable"]), ([], 1))
        with tempfile.TemporaryDirectory() as directory:
            path = self.write(directory, "name,method,result,expectation\nn,GET+Query,skipped,<b>x\n", "r.csv")
            self.assertIsNone(load_results(path)[0]["expectation"])


class DemoTests(FixtureCase):
    def test_no_arguments_shows_getting_started_and_sends_nothing(self):
        before = len(self.server.hits)
        code, out, err = self.cli()
        self.assertEqual((code, err), (0, ""))
        self.assertIn("GETTING STARTED", out)
        self.assertIn("firestorm --demo", out)
        self.assertEqual(len(self.server.hits), before)

    def test_demo_runs_against_the_builtin_fixture_without_writing_csv(self):
        with tempfile.TemporaryDirectory() as directory:
            previous = os.getcwd()
            os.chdir(directory)
            try:
                code, out, err = self.cli("--demo", "--plain", "--interval", "0")
                written = os.listdir(directory)
            finally:
                os.chdir(previous)
        self.assertEqual(code, 1)
        self.assertIn("RATE LIMITED", out)
        self.assertIn("http://127.0.0.1:", out)
        self.assertIn("exit code 1 is expected", err)
        self.assertEqual(written, [])
        # 418 is configured for the demo pack, so the custom status rows are block signals.
        self.assertIn("configured status", out)

    def test_demo_uses_the_matching_scenario_for_other_packs(self):
        code, out, err = self.cli("--demo", "--pack", "boundaries", "--plain", "--interval", "0")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("/boundary", out)
        self.assertIn("different status", out)

    def test_demo_rejects_targets_and_unsupported_packs(self):
        for extra in (["--url", self.url], ["--host", "127.0.0.1"], ["--allow-remote"], ["--pack", "legacy"]):
            with self.subTest(extra=extra):
                code, _, err = self.cli("--demo", *extra)
                self.assertEqual(code, 2)
                self.assertIn("--demo", err)

    def test_fixture_module_entry_points(self):
        import tests.fixture as shim
        from firestorm import fixture as packaged

        self.assertIs(shim.fixture, packaged.fixture)
        self.assertTrue(callable(packaged.main))


class ReferenceTests(FixtureCase):
    def test_every_signal_has_a_meaning(self):
        reference = rules.signal_reference()
        self.assertEqual([code for code, _, _ in reference], list(rules.SIGNAL_LABELS))
        self.assertTrue(all(meaning for _, _, meaning in reference))

    def test_explain_signals_reflects_rules_and_sends_nothing(self):
        before = len(self.server.hits)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rules.json"
            path.write_text(json.dumps({"divergence_ratio": 0.5, "latency_floor_ms": 750}), encoding="utf-8")
            code, out, _ = self.cli("--explain-signals", "--rules", str(path), "--plain")
            bad = self.cli("--explain-signals", "--rules", str(Path(directory) / "missing.json"))[0]
        self.assertEqual((code, bad), (0, 2))
        self.assertIn("below 0.50", out)
        self.assertIn("750 ms", out)
        self.assertIn("Informational only", out)
        self.assertEqual(len(self.server.hits), before)

    def test_report_has_a_glyph_legend(self):
        code, out, _ = self.cli("--url", self.url, "--pack", "reflection", "--interval", "0", "--no-csv", "--plain")
        self.assertEqual(code, 0)
        self.assertIn("● 2xx", out)
        self.assertIn("⚑ block signal", out)


class PackagingTests(FixtureCase):
    def run_module(self, *args):
        return subprocess.run(
            [sys.executable, *args],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
            cwd=Path(__file__).parent.parent,
        )

    def test_version_flag_matches_package(self):
        import firestorm

        code, out, _ = self.cli("--version")
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), f"firestorm {firestorm.__version__}")

    def test_python_dash_m_runs_the_cli(self):
        run = self.run_module("-m", "firestorm", "--list-packs", "--plain")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("reflection", run.stdout)

    def test_pack_data_ships_inside_the_package(self):
        import firestorm

        self.assertTrue((Path(firestorm.__file__).parent / "probe_packs.json").is_file())
        text = (Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('firestorm = ["probe_packs.json"]', text)
        self.assertIn('firestorm = "firestorm.cli:main"', text)

    def test_checkout_launcher_keeps_old_names(self):
        for name in ("main", "parse_args", "print_report", "detect_blocked", "ProbeClient", "FIELDS"):
            self.assertTrue(hasattr(main, name), name)
        run = self.run_module("main.py", "--version")
        self.assertEqual(run.returncode, 0, run.stderr)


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

    def test_ctrl_c_restores_the_terminal_and_keeps_completed_rows(self):
        import pty

        with tempfile.TemporaryDirectory() as directory:
            results = Path(directory) / "run.csv"
            master, slave = pty.openpty()
            env = {**os.environ, "COLUMNS": "120", "LINES": "40", "TERM": "xterm-256color"}
            env.pop("NO_COLOR", None)
            args = [sys.executable, "main.py", "--url", self.url, "--pack", "core"]
            args += ["--interval", "0.3", "--csv", str(results)]
            process = subprocess.Popen(
                args, stdin=slave, stdout=slave, stderr=slave, env=env, cwd=Path(__file__).parent.parent
            )
            os.close(slave)
            output, started, interrupted = b"", time.monotonic(), False
            try:
                while time.monotonic() - started < 30:
                    if not interrupted and b"LIVE FEED" in output and time.monotonic() - started > 1.5:
                        process.send_signal(signal.SIGINT)
                        interrupted = True
                    if select.select([master], [], [], 0.2)[0]:
                        try:
                            data = os.read(master, 65536)
                        except OSError:
                            break
                        if not data:
                            break
                        output += data
                    elif process.poll() is not None:
                        break
                code = process.wait(timeout=20)
            finally:
                os.close(master)
                if process.poll() is None:
                    process.kill()
                    process.wait()
            text = output.decode("utf-8", errors="replace")
            saved = results.read_text(encoding="utf-8").splitlines()
        self.assertTrue(interrupted)
        self.assertEqual(code, 130, text[-2000:])
        self.assertIn("\x1b[?1049l", text)
        self.assertIn("CANCELLED", text.rsplit("\x1b[?1049l", 1)[1])
        self.assertNotIn("Traceback", text)
        self.assertGreater(len(saved), 1)
        self.assertLess(len(saved), 60)



class SnapshotAndDeliveryTests(FixtureCase):
    """3.11.0: expectations written from a run, and inputs answered differently by delivery."""

    def demo(self, directory, *extra):
        csv_path = str(Path(directory) / "run.csv")
        return csv_path, self.cli(
            "--url", self.url + "mixed", "--pack", "reflection", "--interval", "0", "--plain",
            "--csv", csv_path, *extra,
        )  # fmt: skip

    def test_written_expectations_are_met_by_the_same_run_and_notice_a_change(self):
        with tempfile.TemporaryDirectory() as directory:
            written = str(Path(directory) / "expect.json")
            csv_path, (code, out, err) = self.demo(directory, "--write-expectations", written, "--table", "none")
            self.assertEqual((code, err), (0, ""))
            self.assertIn("Expectations written", out)
            data = json.loads(Path(written).read_text(encoding="utf-8"))
            self.assertIn("review", data["comment"])
            self.assertTrue(all({"probe", "result", "status"} <= set(entry) for entry in data["expectations"]))
            # GET is denied and POST is not, so an input sent both ways needs one entry per delivery.
            self.assertTrue(any("delivery" in entry for entry in data["expectations"]))
            code, out, _ = self.cli("--from-csv", csv_path, "--expect", written, "--quiet", "--plain")
            self.assertEqual(code, 0)
            self.assertIn("unmet 0", out)
            self.assertIn("rules without a matching row 0", out)
            hits = len(self.server.hits)
            code, out, _ = self.cli(
                "--url", self.url, "--pack", "reflection", "--interval", "0", "--plain", "--no-csv",
                "--expect", written, "--quiet",
            )  # fmt: skip
            self.assertGreater(len(self.server.hits), hits)
            self.assertEqual(code, 4)

    def test_snapshot_escapes_patterns_and_leaves_out_unanswered_rows(self):
        from firestorm.expectations import evaluate, load_expectations, snapshot, snapshot_json

        def row(name, method, result, status, category="c"):
            return {"phase": "probe", "category": category, "name": name, "method": method, "result": result, "status": status}

        rows = [
            row("a[1]*", "GET+Query", "no_block_signal", 200),
            row("a[1]*", "POST+Form", "no_block_signal", 200),
            row("ax1yz", "GET+Query", "block_signal", 403),
            row("'=sum", "GET+Query", "ambiguous", 403),
            row("gone", "GET+Query", "skipped", None),
            row("reset", "GET+Query", "transport_error", None),
            row("limit", "GET+Query", "rate_limited", 429),
            row("bad\x1bname", "GET+Query", "no_block_signal", 200),
            {"phase": "baseline", "category": "c", "name": "control", "method": "GET+Query", "result": "no_block_signal", "status": 200},
        ]
        entries, left_out = snapshot(rows)
        self.assertEqual(left_out, 4)
        self.assertEqual([entry["probe"] for entry in entries], ["a[[]1][*]", "ax1yz", "=sum"])
        self.assertNotIn("delivery", entries[0])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "e.json"
            path.write_text(snapshot_json(entries), encoding="utf-8")
            checks = evaluate(load_expectations(path), rows)
        self.assertEqual((checks["met"], checks["unmet"], checks["unmatched"]), (4, [], []))

    def test_write_expectations_is_refused_where_it_cannot_work(self):
        with tempfile.TemporaryDirectory() as directory:
            existing = Path(directory) / "expect.json"
            existing.write_text('[{"probe":"*","status":200}]', encoding="utf-8")
            hits = len(self.server.hits)
            for args in (
                ("--url", self.url, "--expect", str(existing), "--write-expectations", str(existing)),
                ("--url", self.url, "--dry-run", "--write-expectations", str(Path(directory) / "n.json")),
                ("--trend", "a.csv", "b.csv", "--write-expectations", str(Path(directory) / "n.json")),
            ):
                with self.subTest(args=args[:3]):
                    code, _, err = self.cli(*args)
                    self.assertEqual(code, 2)
                    self.assertIn("--write-expectations", err + " ".join(args))
            self.assertEqual(len(self.server.hits), hits)
            self.assertEqual(existing.read_text(encoding="utf-8"), '[{"probe":"*","status":200}]')

    def test_inputs_answered_differently_by_delivery_are_listed_in_every_report(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = {kind: str(Path(directory) / f"r.{kind}") for kind in ("json", "md", "html")}
            _, (code, out, _) = self.demo(
                directory, "--json", paths["json"], "--markdown", paths["md"], "--html", paths["html"]
            )
            self.assertEqual(code, 0)
            self.assertIn("DIFFERENT OUTCOME BY DELIVERY", out)
            data = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
            item = next(i for i in data["delivery_differences"] if i["name"] == "inert_markup_marker")
            self.assertEqual(item["deliveries"]["GET+Query"]["status"], "403")
            self.assertEqual(item["deliveries"]["POST+Form"]["status"], "200")
            self.assertIn("## Same input, different outcome by delivery", Path(paths["md"]).read_text(encoding="utf-8"))
            self.assertIn("Same input, different outcome by delivery", Path(paths["html"]).read_text(encoding="utf-8"))

    def test_uniform_answers_and_unsent_deliveries_are_not_differences(self):
        from firestorm.history import delivery_differences

        rows = [
            {"phase": "probe", "category": "c", "name": "n", "method": "GET+Query", "result": "block_signal", "status": 403},
            {"phase": "probe", "category": "c", "name": "n", "method": "POST+Form", "result": "block_signal", "status": 403},
            {"phase": "probe", "category": "c", "name": "n", "method": "POST+JSON", "result": "skipped", "status": None},
            {"phase": "baseline", "category": "c", "name": "n", "method": "POST+JSON", "result": "no_block_signal", "status": 200},
        ]
        self.assertEqual(delivery_differences(rows), [])
        code, out, _ = self.cli("--demo", "--pack", "reflection", "--plain")
        self.assertEqual(code, 0)
        self.assertNotIn("DIFFERENT OUTCOME BY DELIVERY", out)

    def test_trend_writes_markdown_and_never_over_an_input(self):
        with tempfile.TemporaryDirectory() as directory:
            first, _ = self.demo(directory)
            second = str(Path(directory) / "second.csv")
            self.cli("--url", self.url, "--pack", "reflection", "--interval", "0", "--plain", "--csv", second, "--quiet")
            report = str(Path(directory) / "trend.md")
            code, out, err = self.cli("--trend", first, second, "--markdown", report, "--plain")
            self.assertEqual((code, err), (0, ""))
            self.assertIn("Markdown saved", out)
            text = Path(report).read_text(encoding="utf-8")
            self.assertIn("trend across 2 saved runs", text)
            self.assertIn("| inert_markup_marker | GET+Query | ambiguous (HTTP 403) | no_block_signal (HTTP 200) |", text)
            self.assertIn("nothing was sent", text)
            code, _, err = self.cli("--trend", first, second, "--markdown", first)
            self.assertEqual(code, 2)
            self.assertIn("choose another output path", err)


if __name__ == "__main__":
    unittest.main()
