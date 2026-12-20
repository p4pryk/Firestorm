"""Line up several saved runs and show which deliveries did not stay the same.

Offline only: it reads results CSVs and sends nothing. A delivery whose status or
result differs between runs is listed with its state in every run. As everywhere in
Firestorm, the cause of a difference is not inferred.
"""

import json
from collections import Counter
from pathlib import Path

from .engine import VERSION
from .history import _keyed, _text, is_notable

MAX_RUNS = 20


def build_trend(runs):
    """``runs`` is ``[(label, rows), ...]`` in chronological order."""
    summaries, keyed = [], []
    for label, rows in runs:
        probes = [row for row in rows if row.get("phase") != "baseline"]
        summaries.append(
            {
                "label": label,
                "probe_rows": len(probes),
                "control_rows": len(rows) - len(probes),
                "results": dict(Counter(row.get("result") for row in probes)),
                "notable": sum(is_notable(row) for row in rows),
            }
        )
        keyed.append({key: row for key, row in _keyed(probes).items()})
    order = list(dict.fromkeys(key for run in keyed for key in run))
    flips, stable = [], 0
    for key in order:
        states = [
            None if key not in run else (_text(run[key].get("status")), _text(run[key].get("result")))
            for run in keyed
        ]
        # A CSV written before the status column existed cannot disagree about the status.
        known = [None if key not in run else "status" in run[key] for run in keyed]
        transitions = sum(
            (a != b) if (a is None or b is None or (ka and kb)) else (a[1] != b[1])
            for a, b, ka, kb in zip(states, states[1:], known, known[1:])
        )
        if transitions:
            flips.append(
                {"category": key[1], "name": key[2], "method": key[3], "states": states, "transitions": transitions}
            )
        else:
            stable += 1
    flips.sort(key=lambda item: -item["transitions"])
    return {"runs": summaries, "flips": flips, "stable": stable}


def trend_json(trend):
    report = {
        "firestorm_version": VERSION,
        "confirmation": "unconfirmed",
        "source": "results_csv",
        "runs": trend["runs"],
        "stable_deliveries": trend["stable"],
        "changing_deliveries": [
            {
                "category": item["category"],
                "name": item["name"],
                "method": item["method"],
                "transitions": item["transitions"],
                "states": [None if state is None else {"status": state[0], "result": state[1]} for state in item["states"]],
            }
            for item in trend["flips"]
        ],
    }
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def _md(value):
    return str(value if value is not None else "—").replace("|", "\\|").replace("\n", " ")


def trend_markdown(trend, limit=200):
    """The trend as a Markdown summary for a ticket or a review."""
    runs = trend["runs"]
    out = [
        f"# Firestorm {VERSION} trend across {len(runs)} saved runs",
        "",
        "> **Unconfirmed.** Rendered from saved results; nothing was sent. A delivery that changed",
        "> between runs is an observation, and its cause is not inferred.",
        "",
        f"Deliveries that changed: {len(trend['flips'])}. Stayed the same: {trend['stable']}.",
        "",
        "| Run | File | Probe rows | Results | Notable rows |",
        "| --- | --- | --- | --- | --- |",
    ]
    for index, run in enumerate(runs, 1):
        results = ", ".join(f"{name} {count}" for name, count in run["results"].items())
        out.append(f"| {index} | {_md(run['label'])} | {run['probe_rows']} | {_md(results)} | {run['notable']} |")
    out += ["", "## Deliveries that changed", ""]
    if trend["flips"]:
        out.append("| Probe | Delivery | " + " | ".join(str(index) for index in range(1, len(runs) + 1)) + " |")
        out.append("| --- | --- |" + " --- |" * len(runs))
        for item in trend["flips"][:limit]:
            cells = ["—" if state is None else _md(f"{state[1]} (HTTP {state[0]})") for state in item["states"]]
            out.append(f"| {_md(item['name'])} | {_md(item['method'])} | " + " | ".join(cells) + " |")
        if len(trend["flips"]) > limit:
            out += ["", f"{len(trend['flips']) - limit} more are in the JSON export."]
    else:
        out.append("Every delivery kept its status and result in every run.")
    return "\n".join(out) + "\n"


def run_labels(paths):
    """Short, distinct labels for the files: the name, or the full path on a clash."""
    names = [Path(path).name for path in paths]
    return [name if names.count(name) == 1 else str(path) for name, path in zip(names, paths)]
