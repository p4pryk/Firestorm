"""Compare a run with an earlier Firestorm CSV and build the JSON export.

A change between two runs is an observation about two points in time. It does not
say why the response changed: a WAF rule, an application deploy, a cache or plain
nondeterminism can all produce the same difference.
"""

import csv
import json
from collections import Counter

from engine import FIELDS, VERSION
from runner import csv_safe

COMPARED = ("status", "result", "comparison", "signals")
# Timing is too noisy to treat as a change between two separate runs.
VOLATILE_SIGNALS = {"latency_outlier"}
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


def load_previous(path):
    with open(path, encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or not {"name", "method", "result"} <= set(reader.fieldnames):
            raise ValueError("comparison file is not a Firestorm results CSV")
        rows = []
        for row in reader:
            if len(rows) >= MAX_PREVIOUS_ROWS:
                raise ValueError("comparison file has too many rows")
            rows.append(row)
    return rows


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
    return {
        "changed": changed,
        "added": [row for key, row in new.items() if key not in old],
        "removed": [row for key, row in old.items() if key not in new],
        "unchanged": sum(key in old for key in new) - len(changed),
    }


def json_report(config, outcome, changes=None):
    """Machine-readable run record. Same minimized fields as the CSV; no bodies."""
    rows = [{key: row.get(key) for key in ("id", *FIELDS)} for row in outcome["rows"]]
    probes = [row for row in rows if row["phase"] != "baseline"]
    signals = Counter(code for row in rows for code in (row["signals"] or "").split(";") if code)
    report = {
        "firestorm_version": VERSION,
        "endpoint": config.url,
        "confirmation": "unconfirmed",
        "stop_reason": outcome["stop_reason"],
        "requests": outcome["requests"],
        "planned": outcome["planned"],
        "elapsed_seconds": outcome["elapsed_seconds"],
        "summary": {
            "probe_rows": len(probes),
            "control_rows": len(rows) - len(probes),
            "results": dict(Counter(row["result"] for row in probes)),
            "signals": dict(signals),
        },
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
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
