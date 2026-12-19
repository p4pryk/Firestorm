"""Shared, cancellable scan loop. Baselines consume the same request budget."""

import csv
import io
import json
import re
import time
from dataclasses import dataclass, field
from threading import Event

from . import rules
from .engine import FIELDS, ProbeClient, deliveries, send_payload

CONTROL = "firestorm-control"


@dataclass
class ScanConfig:
    url: str
    timeout: float = 5
    interval: float = 0.2
    max_requests: int = 100
    block_status: set = field(default_factory=set)
    baseline: bool = True
    control_samples: int = 1
    rules: object = None
    only_deliveries: object = None
    repeat: int = 1
    max_time: float = None


def neutral_fields(fields):
    if isinstance(fields, dict):
        return {key: CONTROL for key in fields}
    # Ordered pairs keep repeated names; converting them to a dict loses the probe.
    return [[key, CONTROL] for key, _ in fields]


def neutral_delivery(kwargs):
    """Keep transport/field names, replace the input; no attack-trigger baseline."""
    control = {}
    for key in ("params", "json"):
        if key in kwargs:
            control[key] = neutral_fields(kwargs[key])
    if "headers" in kwargs:
        control["headers"] = {
            # Keep only the Content-Type that a JSON/XML body delivery added itself.
            key: value if key.lower() == "content-type" and "data" in kwargs else CONTROL
            for key, value in kwargs["headers"].items()
        }
        if "Cookie" in control["headers"]:
            control["headers"]["Cookie"] = "session=" + CONTROL
    if "data" in kwargs:
        if isinstance(kwargs["data"], (dict, list)):
            control["data"] = neutral_fields(kwargs["data"])
        else:
            content = kwargs.get("headers", {}).get("Content-Type")
            control["data"] = (
                '{"probe":"firestorm-control"}'
                if content == "application/json"
                else "<probe>firestorm-control</probe>"
            )
    return control


def baseline_key(method, control):
    return method, json.dumps(control, sort_keys=True)


def compare(row, baseline):
    if baseline is None:
        return "not_collected"
    if baseline["status"] is None:
        return "unavailable"
    if baseline["result"] != "no_block_signal" or baseline.get("_unstable"):
        return "baseline_inconclusive"
    if row["status"] is None or row["body_truncated"] or baseline["body_truncated"]:
        return "incomplete_sample"
    if row["status"] == baseline["status"] and row["sample_sha256"] == baseline["sample_sha256"]:
        return "same_sample"
    return "different_sample"


def control_stability(samples):
    """Run-to-run similarity of repeated controls, or ``None`` if not measurable.

    Returns ``0.0`` when the samples disagree on status: such a control cannot
    establish normal behavior at all.
    """
    first = samples[0]
    if len(samples) < 2 or any(s["status"] is None or s["body_truncated"] for s in samples):
        return None
    if any(s["status"] != first["status"] for s in samples):
        return 0.0
    return round(min(rules.body_similarity(first["_body"], s["_body"]) for s in samples[1:]), 3)


def selected_deliveries(category, payload, only=None):
    """Return ``(attempts, supported)``; ``only`` keeps the named delivery methods.

    ``supported`` stays true when a filter removed every delivery, so a filtered
    input is not reported as an unsupported one.
    """
    attempts = list(deliveries(category, payload))
    if only is None:
        return attempts, bool(attempts)
    return [attempt for attempt in attempts if attempt[0] in only], bool(attempts)


def same_response(first, other):
    """Two attempts agree on status and, when both samples are complete, on content."""
    if first.get("status") is None or first.get("status") != other.get("status"):
        return False
    if first.get("body_truncated") or other.get("body_truncated"):
        return True
    return first.get("sample_sha256") == other.get("sample_sha256")


def schedule(corpus, baseline=True, control_samples=1, only=None, repeat=1):
    """The exact request order a run would use, without sending anything."""
    steps, controls = [], set()
    for category, payloads in corpus.items():
        for payload in payloads:
            for method, kwargs in selected_deliveries(category, payload, only)[0]:
                key = baseline_key(method, neutral_delivery(kwargs))
                if baseline and key not in controls:
                    controls.add(key)
                    control = {"phase": "baseline", "category": "baseline", "name": "neutral_control"}
                    steps.extend({**control, "method": method} for _ in range(control_samples))
                probe = {
                    "phase": "probe",
                    "category": clean_text(category),
                    "name": clean_text(payload.get("name")),
                    "method": method,
                }
                steps.extend({**probe, "attempt": attempt} for attempt in range(1, repeat + 1))
    return steps


def planned_requests(corpus, baseline=True, control_samples=1, only=None, repeat=1):
    return len(schedule(corpus, baseline, control_samples, only, repeat))


ATTEMPT_ERRORS = {"transport_error", "server_error", "rate_limited"}


def _signal_codes(row):
    row["signals"] = ";".join(signal.code for signal in row.get("_signals") or ())


def _repeat(client, config, row, delivery, done, unfinished, record):
    """Send the same delivery again. The first attempt stays the row; the rest measure agreement.

    The row is recorded even when Ctrl+C arrives mid-way, so a completed observation is kept.
    """
    category, payload, method, kwargs = delivery
    attempts = agree = 1
    failed = []
    try:
        if row.get("status") is not None:
            while attempts < config.repeat:
                if done():
                    unfinished.append(True)
                    break
                again = client.observe(config.url, category, payload, method, kwargs, config.block_status)
                if again.get("result") == "skipped":
                    unfinished.append(True)
                    break
                attempts += 1
                agree += same_response(row, again)
                if again.get("result") in ATTEMPT_ERRORS and again.get("result") != row.get("result"):
                    failed.append(again["result"])
    finally:
        row.update(attempts=attempts, attempts_agree=agree)
        extra = []
        if agree < attempts:
            extra.append(rules.Signal("inconsistent", rules.SIGNAL_LABELS["inconsistent"], f"{agree}/{attempts} agree"))
        if failed:
            # An error that only a later attempt met must still be visible and fail the run.
            extra.append(rules.Signal("attempt_error", rules.SIGNAL_LABELS["attempt_error"], ", ".join(failed)))
        row["_signals"] = tuple(row.get("_signals") or ()) + tuple(extra)
        _signal_codes(row)
        record(row)


def run_scan(config, corpus, on_row=None, cancel=None):
    cancel = cancel if cancel is not None else Event()
    client = ProbeClient(
        config.timeout, config.interval, config.max_requests, cancel=cancel, ruleset=config.rules
    )
    rows, controls = [], {}
    started = time.monotonic()
    client.deadline = None if config.max_time is None else started + config.max_time

    def record(row):
        row["id"] = len(rows) + 1
        rows.append(row)
        if on_row:
            # Callbacks get the same minimized row that is exported: no body sample.
            on_row({key: value for key, value in row.items() if not key.startswith("_")}, client.count)

    # Set when a stop left selected work unsent; ending exactly on a limit is still "completed".
    unfinished = []

    def done():
        # Checked between requests; the client re-checks after its pacing wait.
        if client.deadline is not None and time.monotonic() >= client.deadline:
            client.timed_out = True
        return client.timed_out or cancel.is_set() or client.stopped or client.count >= client.max_requests

    def halted():
        if done():
            unfinished.append(True)
            return True
        return False

    def unsent(row):
        """A row the client refused because a limit or a cancel arrived while it waited."""
        if row.get("result") == "skipped" and done():
            unfinished.append(True)
            return True
        return False

    try:
        for category, payloads in corpus.items():
            for payload in payloads:
                if halted():
                    break
                attempts, supported = selected_deliveries(category, payload, config.only_deliveries)
                if not supported:
                    record(send_payload(client, config.url, category, payload)[0])
                for method, kwargs in attempts:
                    if halted():
                        break
                    baseline = None
                    if config.baseline:
                        control = neutral_delivery(kwargs)
                        key = baseline_key(method, control)
                        if key not in controls:
                            samples = []
                            while len(samples) < config.control_samples and not (samples and done()):
                                sample = client.observe(
                                    config.url,
                                    "baseline",
                                    {"name": "neutral_control", "value": CONTROL},
                                    method,
                                    control,
                                    config.block_status,
                                    phase="baseline",
                                )
                                if unsent(sample):
                                    break
                                sample["comparison"] = "control"
                                samples.append(sample)
                            if not samples:
                                break
                            stability = control_stability(samples)
                            for sample in samples:
                                sample["control_stability"] = stability
                                record(sample)
                            samples[0]["_stability"] = stability
                            # Controls that disagree on status establish nothing.
                            samples[0]["_unstable"] = len({sample["status"] for sample in samples}) > 1
                            controls[key] = samples[0]
                        baseline = controls[key]
                    if halted():
                        break
                    row = client.observe(config.url, category, payload, method, kwargs, config.block_status)
                    if unsent(row):
                        break
                    row["comparison"] = compare(row, baseline)
                    if baseline:
                        row.update(baseline_status=baseline["status"], baseline_result=baseline["result"])
                        similarity, extra = rules.comparison_signals(
                            row,
                            baseline,
                            body=row.get("_body"),
                            baseline_body=baseline.get("_body"),
                            ruleset=config.rules,
                            stability=baseline.get("_stability"),
                        )
                        row["similarity"] = similarity
                        row["_signals"] = tuple(row.get("_signals") or ()) + extra
                    if config.repeat > 1 and row.get("result") != "skipped":
                        _repeat(client, config, row, (category, payload, method, kwargs), done, unfinished, record)
                    else:
                        _signal_codes(row)
                        record(row)
    except KeyboardInterrupt:
        cancel.set()
    finally:
        client.close()
        # Drop transient, privacy-sensitive working fields before anything is
        # exported or returned. Response bodies never leave the process.
        for row in rows:
            for key in [key for key in row if key.startswith("_")]:
                del row[key]
            row.update(category=clean_text(row.get("category")), name=clean_text(row.get("name")))
        assign_response_groups(rows)
    planned = schedule(
        corpus, config.baseline, config.control_samples, config.only_deliveries, config.repeat
    )
    reason = (
        "cancelled"
        if cancel.is_set()
        else "rate_limited"
        if client.stopped
        else "time_limit_reached"
        if client.timed_out and unfinished
        else "budget_reached"
        if client.count >= config.max_requests and unfinished
        else "completed"
    )
    return {
        "rows": rows,
        "requests": client.count,
        "stop_reason": reason,
        "planned": len(planned),
        "elapsed_seconds": round(time.monotonic() - started, 2),
    }


def group_label(index):
    """A, B ... Z, AA, AB ... for response groups."""
    label = ""
    index += 1
    while index:
        index, remainder = divmod(index - 1, 26)
        label = chr(65 + remainder) + label
    return label


def assign_response_groups(rows):
    """Label rows that received the same status and the same complete body sample.

    Letters follow first appearance. Truncated or missing samples get no group,
    because two truncated bodies are not known to be equal.
    """
    groups = {}
    for row in rows:
        row["response_group"] = None
        if row.get("status") is None or row.get("body_truncated") or not row.get("sample_sha256"):
            continue
        key = (row["status"], row["sample_sha256"])
        row["response_group"] = groups.setdefault(key, group_label(len(groups)))
    return len(groups)


_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def clean_text(value):
    """Replace control characters, so a name cannot carry terminal escape sequences."""
    return _CONTROL_CHARS.sub(" ", value) if isinstance(value, str) else value


def csv_safe(value):
    """Neutralize spreadsheet formula prefixes in exported text."""
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def csv_text(rows):
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=("id", *FIELDS), extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({key: csv_safe(value) for key, value in row.items()})
    return buffer.getvalue()
