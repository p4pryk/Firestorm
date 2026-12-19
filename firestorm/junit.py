"""JUnit XML for pipelines that already display test reports.

Only checks the operator asked for become test cases: each expectation rule, each
delivery compared with an earlier run, and whether the run itself finished cleanly.
A passing case is a matched expectation or an unchanged observation. It is not a
security pass, and the file says so in its properties.
"""

import re
import xml.etree.ElementTree as ET

from .engine import VERSION
from .expectations import describe, selector

# Characters XML 1.0 cannot carry, even escaped.
_INVALID = re.compile("[^\u0009\u000a\u000d\u0020-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
ERRORS = {"transport_error", "server_error", "rate_limited"}


def _text(value):
    return _INVALID.sub("?", "" if value is None else str(value))


def _suite(root, name):
    return ET.SubElement(root, "testsuite", name=name)


def _case(suite, classname, name):
    return ET.SubElement(suite, "testcase", classname=classname, name=_text(name)[:300])


def _close(suite):
    cases = suite.findall("testcase")
    suite.set("tests", str(len(cases)))
    suite.set("failures", str(sum(case.find("failure") is not None for case in cases)))
    suite.set("errors", str(sum(case.find("error") is not None for case in cases)))
    suite.set("skipped", str(sum(case.find("skipped") is not None for case in cases)))


def junit_report(config, outcome, changes=None):
    root = ET.Element("testsuites", name=f"Firestorm {VERSION}")
    run = _suite(root, "firestorm.run")
    properties = ET.SubElement(run, "properties")
    for key, value in (
        ("endpoint", config.url),
        ("confirmation", "unconfirmed"),
        ("meaning", "A passing case is a matched expectation or an unchanged observation, not a security pass."),
    ):
        ET.SubElement(properties, "property", name=key, value=_text(value))
    case = _case(run, "firestorm.run", "run finished without a 429, transport or server error")
    rows = outcome["rows"]
    bad = [
        row
        for row in rows
        if row.get("result") in ERRORS or "attempt_error" in str(row.get("signals") or "").split(";")
    ]
    if outcome.get("offline"):
        ET.SubElement(case, "skipped", message="rendered from a saved results CSV; nothing was sent")
    elif bad or outcome["stop_reason"] in {"rate_limited", "cancelled"}:
        detail = "\n".join(
            f"#{row.get('id')} {row.get('name')} {row.get('method')}: "
            + (row.get("result") if row.get("result") in ERRORS else "a repeat attempt failed")
            for row in bad[:50]
        )
        message = f"stop reason: {outcome['stop_reason'].replace('_', ' ')}; {len(bad)} error rows"
        if outcome["stop_reason"] == "rate_limited":
            message += "; an HTTP 429 stopped the run"
        ET.SubElement(case, "error", message=_text(message)).text = _text(detail)
    elif outcome["stop_reason"] in {"budget_reached", "time_limit_reached"}:
        # Not an error, and not a clean pass either: part of the selection was never sent.
        message = f"stop reason: {outcome['stop_reason'].replace('_', ' ')}; some selected requests were not sent"
        ET.SubElement(case, "skipped", message=message)
    _close(run)

    checks = outcome.get("expectations")
    if checks is not None:
        suite = _suite(root, "firestorm.expectations")
        unmet = {}
        for item in checks["unmet"]:
            unmet.setdefault(item["rule"]["index"], []).append(item)
        missing = {rule["index"] for rule in checks["unmatched"]}
        for rule in checks["all"]:
            case = _case(suite, "firestorm.expectations", f"{rule['index']}. {selector(rule)}: {describe(rule)}")
            if rule["index"] in missing:
                ET.SubElement(case, "failure", message="no row to check").text = "The rule matched no row."
            elif rule["index"] in unmet:
                items = unmet[rule["index"]]
                detail = "\n".join(
                    f"{item['row'].get('name')} {item['row'].get('method')}: observed {item['observed']}"
                    for item in items[:50]
                )
                message = f"{len(items)} rows did not match; the cause is not inferred"
                ET.SubElement(case, "failure", message=_text(message)).text = _text(detail)
        _close(suite)

    if changes is not None:
        suite = _suite(root, "firestorm.changes")
        case = _case(suite, "firestorm.changes", f"{changes['unchanged']} unchanged since the previous run (deliveries)")
        entries = [
            (
                item["row"],
                "; ".join(f"{name}: {a or '-'} -> {b or '-'}" for name, (a, b) in item["deltas"].items()),
            )
            for item in changes["changed"]
        ]
        entries += [(row, "not in previous run") for row in changes["added"]]
        entries += [(row, "missing from this run") for row in changes["removed"]]
        for row, change in entries[:2000]:
            name = "neutral control" if row.get("phase") == "baseline" else row.get("name")
            case = _case(suite, "firestorm.changes", f"{name} {row.get('method')}")
            ET.SubElement(case, "failure", message=_text(change)[:500]).text = "The cause of a change is not inferred."
        _close(suite)
    ET.indent(root)
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"
