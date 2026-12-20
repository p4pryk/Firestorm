"""Compare a run with an earlier Firestorm CSV and build the JSON export.

A change between two runs is an observation about two points in time. It does not
say why the response changed: a WAF rule, an application deploy, a cache or plain
nondeterminism can all produce the same difference.
"""

import csv
import json
import math
from collections import Counter

from .engine import FIELDS, RESULTS, VERSION
from .expectations import describe, selector
from .runner import clean_text, csv_safe

COMPARED = ("status", "result", "comparison", "signals")
# Timing is too noisy to treat as a change between two separate runs.
# A status shift restates the status and baseline columns, which are compared directly;
# leaving it out keeps a CSV from an older version comparable.
VOLATILE_SIGNALS = {"latency_outlier", "status_shift"}
MAX_PREVIOUS_ROWS = 100000


def _text(value):
    return "" if value is None else str(csv_safe(value))


def _signals(value):
    return ";".join(sorted(set(_text(value).split(";")) - VOLATILE_SIGNALS - {""}))


def _keyed(rows):
    """Key rows by identity plus occurrence, so repeated controls stay distinct."""
    seen, keyed = Counter(), {}
    for row in rows:
        identity = tuple(_text(row.get(key)) for key in ("phase", "category", "name", "method"))
        keyed[(*identity, seen[identity])] = row
        seen[identity] += 1
    return keyed


def load_previous(path, label="comparison file"):
    try:
        return _read_previous(path, label)
    except csv.Error as exc:
        raise ValueError(f"cannot read {label}: {exc}") from exc


def _read_previous(path, label):
    with open(path, encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or not {"name", "method", "result"} <= set(reader.fieldnames):
            raise ValueError(f"{label} is not a Firestorm results CSV")
        rows = []
        for row in reader:
            if len(rows) >= MAX_PREVIOUS_ROWS:
                raise ValueError(f"{label} has too many rows")
            # A saved file is input like any other: no terminal escapes from its fields.
            rows.append({key: clean_text(value) for key, value in row.items()})
    return rows


_INTEGERS = ("id", "status", "body_bytes_sampled", "baseline_status", "attempts", "attempts_agree")
_FLOATS = ("elapsed_ms", "similarity", "control_stability")


def load_results(path):
    """Read a Firestorm results CSV back into typed rows, to render it again offline."""
    rows = load_previous(path, "results file")
    for number, row in enumerate(rows, 2):
        for key, value in list(row.items()):
            row[key] = None if value in ("", None) or key is None else value
        try:
            for key in _INTEGERS:
                if row.get(key) is not None:
                    if not (row[key].isascii() and row[key].isdigit() and len(row[key]) <= 12):
                        raise ValueError(key)
                    row[key] = int(row[key])
            for key in _FLOATS:
                if row.get(key) is not None:
                    # Keep whole numbers whole, so a re-exported CSV is identical.
                    whole = row[key].isascii() and row[key].isdigit() and len(row[key]) <= 12
                    row[key] = int(row[key]) if whole else float(row[key])
        except ValueError as exc:
            raise ValueError(f"results file line {number}: a numeric column is not a number") from exc
        if any(isinstance(row.get(key), float) and not math.isfinite(row[key]) for key in _FLOATS):
            raise ValueError(f"results file line {number}: a numeric column is not finite")
        ranges = (
            ("status", 100, 599),
            ("baseline_status", 100, 599),
            ("id", 0, 10**9),
            ("body_bytes_sampled", 0, 10**9),
            ("elapsed_ms", 0, 10**9),
            ("similarity", 0, 1),
            ("control_stability", 0, 1),
            ("attempts", 1, 5),
            ("attempts_agree", 0, 5),
        )
        for key, low, high in ranges:
            if row.get(key) is not None and not low <= row[key] <= high:
                raise ValueError(f"results file line {number}: {key} is out of range")
        row["body_truncated"] = str(row.get("body_truncated")).lower() == "true"
        row["expectation"] = row.get("expectation") if row.get("expectation") in {"met", "unmet"} else None
        # CSVs from before the phase column still mark their controls by name.
        control = row.get("category") == "baseline" and row.get("name") == "neutral_control"
        row["phase"] = row.get("phase") or ("baseline" if control else "probe")
        if row.get("result") not in RESULTS or row["phase"] not in {"probe", "baseline"}:
            raise ValueError(f"results file line {number}: unknown result or phase")
    if not rows:
        raise ValueError("results file has no rows")
    return rows


def _run_lines(outcome):
    if outcome.get("offline"):
        return ["- Source: a saved results CSV; nothing was sent"]
    return [
        f"- Stop reason: {outcome['stop_reason'].replace('_', ' ')}",
        f"- Requests: {outcome['requests']} sent of {outcome['planned']} planned, "
        f"{outcome['elapsed_seconds']:.2f}s",
    ]


def diff_runs(previous, current):
    """Return changed, added and removed deliveries between two runs."""
    old, new = _keyed(previous), _keyed(current)
    changed = []
    for key, row in new.items():
        before = old.get(key)
        if before is None:
            continue
        deltas = {}
        for name in COMPARED:
            normalize = _signals if name == "signals" else _text
            # A CSV written before a column existed cannot disagree about it.
            if name in before and normalize(before[name]) != normalize(row.get(name)):
                deltas[name] = (normalize(before[name]), normalize(row.get(name)))
        if deltas:
            changed.append({"row": row, "deltas": deltas})
    # Controls are matched by position only, so a different --control-samples or
    # filter shifts them. Unpaired controls are counted, never reported as changes.
    added = [row for key, row in new.items() if key not in old]
    removed = [row for key, row in old.items() if key not in new]
    return {
        "changed": changed,
        "added": [row for row in added if _text(row.get("phase")) != "baseline"],
        "removed": [row for row in removed if _text(row.get("phase")) != "baseline"],
        "unchanged": sum(key in old for key in new) - len(changed),
        "controls_unpaired": sum(_text(row.get("phase")) == "baseline" for row in added + removed),
    }


def is_notable(row):
    """A row worth reading first: anything other than a quiet match with its control."""
    if row.get("phase") == "baseline":
        return row.get("result") != "no_block_signal"
    # A vendor name alone is informational and must not make every row notable.
    # Nor may a watched phrase, which the neutral control can carry as well.
    signals = {
        code
        for code in (row.get("signals") or "").split(";")
        if code and code != "vendor_string" and not code.startswith("watch_")
    }
    return bool(
        row.get("result") != "no_block_signal"
        or signals
        or row.get("comparison") not in {"same_sample", "not_collected"}
    )


def delivery_differences(rows):
    """Inputs whose deliveries did not all get the same status and result.

    The same input sent as a query, a form or JSON and answered differently is worth a
    look, but the cause is not inferred. Deliveries that were never sent are ignored.
    """
    inputs = {}
    for row in rows:
        if row.get("phase") == "baseline" or row.get("result") in (None, "skipped"):
            continue
        key = (_text(row.get("category")), _text(row.get("name")))
        inputs.setdefault(key, {})[_text(row.get("method"))] = (_text(row.get("status")), _text(row.get("result")))
    return [
        {"category": category, "name": name, "states": states}
        for (category, name), states in inputs.items()
        if len(set(states.values())) > 1
    ]


def _count(number, singular, plural=None):
    return f"{number} {singular if number == 1 else plural or singular + 's'}"


def headline(rows):
    """One plain sentence about the run, for people who read nothing else."""
    probes = [row for row in rows if row.get("phase") != "baseline"]
    sent = [row for row in probes if row.get("result") != "skipped"]
    if not sent:
        return "No probe was sent, so there is nothing to compare."
    differing = sum(row.get("comparison") == "different_sample" for row in sent)
    compared = sum(row.get("comparison") in {"same_sample", "different_sample"} for row in sent)
    parts = []
    if compared:
        parts.append(
            f"{differing} of {_count(compared, 'compared probe row')} got a different response than "
            f"{'its' if compared == 1 else 'their'} neutral control"
        )
    else:
        parts.append(f"{_count(len(sent), 'probe row')} could not be compared with a clean neutral control")
    if compared and len(sent) > compared:
        parts.append(f"{len(sent) - compared} could not be compared")
    block = sum(row.get("result") == "block_signal" for row in sent)
    if block:
        parts.append(f"{block} carry a block signal" if block != 1 else "1 carries a block signal")
    errors = sum(row.get("result") in {"transport_error", "server_error", "rate_limited"} for row in sent)
    if errors:
        parts.append(f"{errors} ended in an error or rate limit" if errors != 1 else "1 ended in an error or rate limit")
    return "; ".join(parts) + ". These are observations; nothing is confirmed."


def has_changes(changes):
    return bool(changes and (changes["changed"] or changes["added"] or changes["removed"]))


_MARKDOWN = {"&": "&amp;", "<": "&lt;", ">": "&gt;", "|": "\\|", "`": "'", "\n": " ", "\r": " "}
_MARKDOWN.update({char: "\\" + char for char in "\\[]*"})


def _cell(value):
    """Text for a table cell: no HTML, links, emphasis or cell breaks from input names."""
    text = "—" if value in (None, "") else str(value)
    return "".join(_MARKDOWN.get(char, char) for char in text)


def _table(headers, lines):
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(_cell(value) for value in line) + " |" for line in lines]
    return out


def markdown_report(config, outcome, changes=None, limit=200):
    """A shareable summary for tickets and reviews. Same minimized data as the CSV."""
    rows = outcome["rows"]
    probes = [row for row in rows if row.get("phase") != "baseline"]
    results = Counter(row.get("result") for row in probes)
    signals = Counter(code for row in rows for code in (row.get("signals") or "").split(";") if code)
    notable = [row for row in rows if is_notable(row)]
    out = [
        f"# Firestorm {VERSION} observation report",
        "",
        "> **Unconfirmed.** HTTP status, denial text, reflection, header and baseline differences are",
        "> observations. No WAF block or exploit is confirmed, and there is no effectiveness score.",
        "",
        f"- Endpoint: `{str(config.url).replace('`', '')}`",
        *_run_lines(outcome),
        f"- Rows: {len(probes)} probe deliveries, {len(rows) - len(probes)} neutral controls",
        "",
        headline(rows),
        "",
        "## Observations",
        "",
        *_table(("Result", "Probe rows"), results.most_common()),
        "",
        "## Signals",
        "",
        *(_table(("Signal", "Rows"), signals.most_common()) if signals else ["No additional signals."]),
        "",
    ]
    if changes is not None:
        out += [
            "## Changes since the previous run",
            "",
            f"Changed {len(changes['changed'])}, added {len(changes['added'])}, "
            f"removed {len(changes['removed'])}, unchanged {changes['unchanged']}. "
            "The cause of a change is not inferred.",
            "",
        ]
        lines = [
            (
                item["row"].get("name"),
                item["row"].get("method"),
                "; ".join(f"{name}: {a or '—'} → {b or '—'}" for name, (a, b) in item["deltas"].items()),
            )
            for item in changes["changed"]
        ]
        lines += [(row.get("name"), row.get("method"), "not in previous run") for row in changes["added"]]
        lines += [(row.get("name"), row.get("method"), "missing from this run") for row in changes["removed"]]
        if lines:
            out += [*_table(("Probe", "Delivery", "Change"), lines[:limit]), ""]
    differing = delivery_differences(rows)
    if differing:
        methods = list(dict.fromkeys(method for item in differing for method in item["states"]))
        out += [
            "## Same input, different outcome by delivery",
            "",
            f"{len(differing)} inputs were not answered the same way on every delivery. The cause is not inferred.",
            "",
            *_table(
                ("Probe", *methods),
                [
                    (item["name"], *("{1} (HTTP {0})".format(*item["states"][m]) if m in item["states"] else None for m in methods))
                    for item in differing[:limit]
                ],
            ),
            "",
        ]
    checks = outcome.get("expectations")
    if checks is not None:
        out += [
            "## Expectations",
            "",
            f"Met {checks['met']}, unmet {len(checks['unmet'])}, rules without a matching row "
            f"{len(checks['unmatched'])}. An unmet expectation says the response differed from what "
            "was written, not why.",
            "",
        ]
        lines = [
            (item["row"].get("name"), item["row"].get("method"), describe(item["rule"]), item["observed"])
            for item in checks["unmet"]
        ]
        lines += [(selector(rule), None, describe(rule), "no row to check") for rule in checks["unmatched"]]
        if lines:
            out += [*_table(("Probe", "Delivery", "Expected", "Observed"), lines[:limit]), ""]
    out += ["## Notable rows", ""]
    if notable:
        lines = [
            (
                row.get("id"),
                "neutral control" if row.get("phase") == "baseline" else row.get("name"),
                row.get("method"),
                row.get("status"),
                row.get("result"),
                row.get("comparison"),
                row.get("response_group"),
                "—" if row.get("similarity") is None else f"{row['similarity'] * 100:.0f}%",
                (row.get("signals") or "").replace(";", ", "),
            )
            for row in notable[:limit]
        ]
        headers = ("#", "Probe", "Delivery", "HTTP", "Result", "Comparison", "Group", "Similarity", "Signals")
        out += _table(headers, lines)
        if len(notable) > limit:
            out += ["", f"{len(notable) - limit} more notable rows are in the CSV."]
    else:
        out.append("Every probe quietly matched its neutral control.")
    out += ["", f"{len(rows) - len(notable)} unremarkable rows are omitted here; the CSV has every row.", ""]
    return "\n".join(out)


def json_report(config, outcome, changes=None):
    """Machine-readable run record. Same minimized fields as the CSV; no bodies."""
    rows = [{key: row.get(key) for key in ("id", *FIELDS)} for row in outcome["rows"]]
    probes = [row for row in rows if row["phase"] != "baseline"]
    signals = Counter(code for row in rows for code in (row["signals"] or "").split(";") if code)
    report = {
        "firestorm_version": VERSION,
        "endpoint": config.url,
        "confirmation": "unconfirmed",
        "source": "results_csv" if outcome.get("offline") else "live_run",
        "stop_reason": outcome["stop_reason"],
        "requests": outcome["requests"],
        "planned": outcome["planned"],
        "elapsed_seconds": outcome["elapsed_seconds"],
        "headline": headline(outcome["rows"]),
        "summary": {
            "probe_rows": len(probes),
            "control_rows": len(rows) - len(probes),
            "results": dict(Counter(row["result"] for row in probes)),
            "signals": dict(signals),
        },
        "delivery_differences": [
            {
                "category": item["category"],
                "name": item["name"],
                "deliveries": {
                    method: {"status": status, "result": result} for method, (status, result) in item["states"].items()
                },
            }
            for item in delivery_differences(outcome["rows"])
        ],
        "rows": rows,
    }
    if changes is not None:
        identity = ("phase", "category", "name", "method")
        report["changes"] = {
            "unchanged": changes["unchanged"],
            "changed": [
                {
                    **{key: item["row"].get(key) for key in identity},
                    **{name: {"before": a, "after": b} for name, (a, b) in item["deltas"].items()},
                }
                for item in changes["changed"]
            ],
            "added": [{key: row.get(key) for key in identity} for row in changes["added"]],
            "removed": [{key: row.get(key) for key in identity} for row in changes["removed"]],
        }
    checks = outcome.get("expectations")
    if checks is not None:
        identity = ("category", "name", "method")
        report["expectations"] = {
            "rules": checks["rules"],
            "met": checks["met"],
            "unmet": [
                {
                    **{key: item["row"].get(key) for key in identity},
                    "rule": item["rule"]["index"],
                    "expected": describe(item["rule"]),
                    "observed": item["observed"],
                }
                for item in checks["unmet"]
            ],
            "unmatched": [
                {"rule": rule["index"], "selector": selector(rule), "expected": describe(rule)}
                for rule in checks["unmatched"]
            ],
        }
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
