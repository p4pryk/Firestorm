"""Check a run against expectations the operator wrote down.

An expectation is the operator's own statement about a lab ("this marker should get
HTTP 403 on every delivery"). Firestorm only reports whether the observation matched
it. An unmet expectation says the response differed from what was written, not why,
and a met one confirms neither a WAF block nor that the application is safe.
"""

import fnmatch
import json
import re

from .engine import DELIVERY_NAMES, RESULTS, VERSION
from .rules import SIGNAL_LABELS, load_json

COMPARISONS = (
    "same_sample",
    "different_sample",
    "baseline_inconclusive",
    "incomplete_sample",
    "unavailable",
    "not_collected",
)
_KEYS = {"probe", "category", "delivery", "result", "status", "signals", "not_signals", "comparison", "note"}
_CONDITIONS = ("result", "status", "signals", "not_signals", "comparison")
MAX_EXPECTATIONS = 1000
# A snapshot leaves these out: they describe the run, not a response that can be expected again.
UNSTABLE_RESULTS = ("skipped", "transport_error", "rate_limited")


def _listed(rule, key, index, check, what):
    value = rule.get(key)
    if value is None:
        return None
    values = value if isinstance(value, list) else [value]
    if not values or len(values) > 20 or not all(check(item) for item in values):
        raise ValueError(f"expectations: entry {index}: {key} must be {what}")
    return tuple(values)


_WATCH = re.compile(r"watch_[a-z][a-z0-9_]{1,23}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _code(value):
    """A signal this version can emit; a typo must not pass as a rule that is always met."""
    return isinstance(value, str) and (value in SIGNAL_LABELS or bool(_WATCH.fullmatch(value)))


def _label(value):
    """Printable text that can be written to every report: no control characters, valid UTF-8."""
    if not isinstance(value, str) or not 0 < len(value) <= 200 or _CONTROL.search(value):
        return False
    try:
        value.encode("utf-8")
    except UnicodeError:
        return False
    return True


def load_expectations(path):
    """Read and validate an expectations file. Returns a tuple of normalized rules."""
    with open(path, encoding="utf-8-sig") as handle:
        data = load_json(handle, "expectations")
    entries = data.get("expectations") if isinstance(data, dict) else data
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_EXPECTATIONS:
        raise ValueError(f"expectations: expected a list of 1-{MAX_EXPECTATIONS} entries")
    deliveries = {name.lower(): name for name in DELIVERY_NAMES}
    rules = []
    for index, entry in enumerate(entries, 1):
        if not isinstance(entry, dict) or set(entry) - _KEYS:
            raise ValueError(f"expectations: entry {index}: unknown key or not an object")
        probe = entry.get("probe")
        if not _label(probe):
            raise ValueError(f"expectations: entry {index}: probe must be a printable name or glob")
        category = entry.get("category")
        if category is not None and not _label(category):
            raise ValueError(f"expectations: entry {index}: category must be a printable name or glob")
        delivery = entry.get("delivery")
        if delivery is not None and str(delivery).lower() not in deliveries:
            raise ValueError(f"expectations: entry {index}: delivery must be one of " + ", ".join(DELIVERY_NAMES))
        note = entry.get("note")
        if note is not None and not _label(note):
            raise ValueError(f"expectations: entry {index}: note must be text of up to 200 characters")
        rule = {
            "index": index,
            "probe": probe,
            "category": category,
            "delivery": deliveries[str(delivery).lower()] if delivery is not None else None,
            "note": note,
            "result": _listed(entry, "result", index, lambda v: v in RESULTS, "one of " + ", ".join(RESULTS)),
            "status": _listed(
                entry,
                "status",
                index,
                lambda v: isinstance(v, int) and not isinstance(v, bool) and 100 <= v <= 599,
                "HTTP status codes between 100 and 599",
            ),
            "signals": _listed(entry, "signals", index, _code, "known signal codes (see --explain-signals)"),
            "not_signals": _listed(
                entry, "not_signals", index, _code, "known signal codes (see --explain-signals)"
            ),
            "comparison": _listed(
                entry, "comparison", index, lambda v: v in COMPARISONS, "one of " + ", ".join(COMPARISONS)
            ),
        }
        if all(rule[key] is None for key in _CONDITIONS):
            raise ValueError(f"expectations: entry {index}: needs at least one of " + ", ".join(_CONDITIONS))
        rules.append(rule)
    return tuple(rules)


def describe(rule):
    """One line saying what a rule expects, for reports."""
    parts = []
    if rule["result"]:
        parts.append("result " + " or ".join(rule["result"]))
    if rule["status"]:
        parts.append("HTTP " + " or ".join(str(code) for code in rule["status"]))
    if rule["comparison"]:
        parts.append("comparison " + " or ".join(rule["comparison"]))
    if rule["signals"]:
        parts.append("signals " + ", ".join(rule["signals"]))
    if rule["not_signals"]:
        parts.append("without " + ", ".join(rule["not_signals"]))
    return "; ".join(parts)


def selector(rule):
    text = rule["probe"]
    if rule["category"]:
        text = f"{rule['category']} / {text}"
    return f"{text} @ {rule['delivery']}" if rule["delivery"] else text


def _matches(value, pattern):
    """Glob match; a saved CSV stores a formula-like name with a leading apostrophe."""
    text = str(value or "")
    if fnmatch.fnmatchcase(text, pattern):
        return True
    return text.startswith("'") and text[1:].lstrip().startswith(("=", "+", "-", "@")) and fnmatch.fnmatchcase(text[1:], pattern)


def _applies(rule, row):
    return (
        _matches(row.get("name"), rule["probe"])
        and (rule["category"] is None or _matches(row.get("category"), rule["category"]))
        and (rule["delivery"] is None or row.get("method") == rule["delivery"])
    )


def _problems(rule, row):
    signals = {code for code in str(row.get("signals") or "").split(";") if code}
    problems = []
    if rule["result"] and row.get("result") not in rule["result"]:
        problems.append(f"result {row.get('result') or '—'}")
    if rule["status"] and row.get("status") not in rule["status"]:
        problems.append(f"HTTP {row.get('status') if row.get('status') is not None else '—'}")
    if rule["comparison"] and row.get("comparison") not in rule["comparison"]:
        problems.append(f"comparison {row.get('comparison') or '—'}")
    missing = [code for code in rule["signals"] or () if code not in signals]
    if missing:
        problems.append("missing " + ", ".join(missing))
    present = [code for code in rule["not_signals"] or () if code in signals]
    if present:
        problems.append("has " + ", ".join(present))
    return problems


def evaluate(rules, rows):
    """Mark each probe row ``met``/``unmet`` and return the summary.

    A rule that matches no row is reported as ``unmatched``: the expectation could
    not be checked, which is different from being met.
    """
    unmet, unmatched, met = [], [], 0
    for row in rows:
        row["expectation"] = None
    for rule in rules:
        matched = [
            row
            for row in rows
            if row.get("phase") != "baseline"
            # A row that was never sent can only satisfy a rule that expects exactly that.
            and (row.get("result") != "skipped" or "skipped" in (rule["result"] or ()))
            and _applies(rule, row)
        ]
        if not matched:
            unmatched.append(rule)
        for row in matched:
            problems = _problems(rule, row)
            if problems:
                unmet.append({"row": row, "rule": rule, "observed": "; ".join(problems)})
                row["expectation"] = "unmet"
            else:
                met += 1
                row["expectation"] = row["expectation"] or "met"
    return {"rules": len(rules), "met": met, "unmet": unmet, "unmatched": unmatched, "all": tuple(rules)}


def _plain(value):
    """The name as it was sent: a saved CSV prefixes a formula-like cell with an apostrophe."""
    text = str(value or "")
    if text.startswith("'") and text[1:].lstrip().startswith(("=", "+", "-", "@")):
        return text[1:]
    return text


def snapshot(rows):
    """Turn a run into expectation entries that this same run meets.

    One entry per input when every delivery got the same status and result, otherwise
    one per delivery. Returns ``(entries, left_out)``; rows that were never answered
    (skipped, transport error, rate limited) and names that cannot be written as a
    printable pattern are counted in ``left_out``.
    """
    inputs, left_out = {}, 0
    for row in rows:
        if row.get("phase") == "baseline":
            continue
        name, category = _plain(row.get("name")), _plain(row.get("category"))
        pattern = re.sub(r"([*?\[])", r"[\1]", name)
        status = row.get("status")
        usable = (
            row.get("result") in RESULTS
            and row.get("result") not in UNSTABLE_RESULTS
            and isinstance(status, int)
            and not isinstance(status, bool)
            and 100 <= status <= 599
            and row.get("method") in DELIVERY_NAMES
            and _label(pattern)
            and (not category or _label(category))
        )
        if not usable:
            left_out += 1
            continue
        inputs.setdefault((category, pattern), {})[row["method"]] = (row["result"], status)
    entries = []
    for (category, pattern), deliveries in inputs.items():
        base = {"probe": pattern}
        if category:
            base["category"] = re.sub(r"([*?\[])", r"[\1]", category)
        if len(set(deliveries.values())) == 1:
            result, status = next(iter(deliveries.values()))
            entries.append({**base, "result": result, "status": status})
        else:
            entries += [
                {**base, "delivery": method, "result": result, "status": status}
                for method, (result, status) in deliveries.items()
            ]
    return entries, left_out


def snapshot_json(entries):
    document = {
        "comment": f"Written by firestorm {VERSION} --write-expectations from one run. These are that run's "
        "observations, not a statement of what is correct: review them before relying on them.",
        "expectations": entries,
    }
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def has_unmet(checks):
    return bool(checks and (checks["unmet"] or checks["unmatched"]))
