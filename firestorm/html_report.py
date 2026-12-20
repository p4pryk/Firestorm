"""A self-contained HTML observation report.

One file, no scripts, no network requests: a content security policy in the page
forbids everything except its own inline stylesheet. It carries the same minimized
fields as the CSV and never a response body. Every value is escaped.
"""

from collections import Counter
from html import escape

from .engine import RESULTS, VERSION
from .expectations import describe, selector
from .history import delivery_differences, headline, is_notable
from .rules import SIGNAL_LABELS, signal_label, signal_reference

ROW_LIMIT = 2000
MATRIX_ROWS, MATRIX_COLUMNS = 60, 12
OFFLINE_MEANINGS = {
    "denial_phrase": "A denial phrase from the run's rules is in the sampled body. Application text or a "
    "reflected probe can match too.",
    "body_divergence": "Body similarity to the control is below the divergence ratio the run used.",
    "latency_outlier": "Markedly slower than the control, by the latency thresholds the run used.",
}
GLYPHS = {
    "block_signal": "⚑",
    "no_block_signal": "·",
    "redirect": "↪",
    "ambiguous": "?",
    "rate_limited": "⨯",
    "server_error": "✖",
    "transport_error": "⚡",
    "skipped": "⊘",
}
COMPARISONS = {
    "same_sample": "same sample",
    "different_sample": "different sample",
    "baseline_inconclusive": "control inconclusive",
    "incomplete_sample": "incomplete sample",
    "unavailable": "control unavailable",
    "not_collected": "no control",
    "control": "neutral control",
}
STYLE = """
:root{color-scheme:dark;--bg:#12161c;--panel:#1a2029;--line:#2c3644;--text:#e4e9f0;--soft:#aeb7c6;
--dim:#7b879a;--ember:#ff825b;--amber:#f7b955;--slate:#8aa0bd;--violet:#a69af8;--teal:#6fd3c3;
--red:#f26d5b;--sand:#d1a35f;--pink:#e58fb1}
@media (prefers-color-scheme:light){:root{color-scheme:light;--bg:#f5f6f8;--panel:#fff;--line:#d9dee6;
--text:#1b222c;--soft:#3f4a5a;--dim:#647084;--ember:#c8481f;--amber:#9a6400;--slate:#4b6283;
--violet:#5b4bc4;--teal:#12796b;--red:#c0392b;--sand:#8a6420;--pink:#a8326a}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.5 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1180px;margin:0 auto;padding:32px 20px 56px}
h1{margin:0;font-size:30px;letter-spacing:.14em;color:var(--ember)}
h2{margin:0 0 14px;font-size:12px;letter-spacing:.14em;color:var(--dim);text-transform:uppercase}
.sub{margin:2px 0 0;font-size:12px;letter-spacing:.14em;color:var(--dim);text-transform:uppercase}
.meta{margin:18px 0 0;padding:0;list-style:none;display:flex;flex-wrap:wrap;gap:6px 22px;
color:var(--soft)}
.meta b{color:var(--text);font-weight:600}
.mono,td.n,code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
code{font-size:13px;overflow-wrap:anywhere}
.headline{margin:20px 0 0;font-size:18px;color:var(--text)}
.boundary{margin:22px 0;padding:14px 18px;border:1px solid var(--ember);border-radius:10px;
background:var(--panel);color:var(--soft)}
.boundary strong{color:var(--amber);letter-spacing:.08em}
section{margin-top:18px;padding:18px 20px;background:var(--panel);border:1px solid var(--line);
border-radius:10px;overflow-x:auto}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-top:18px}
.card{padding:14px 16px;background:var(--panel);border:1px solid var(--line);border-radius:10px}
.card span{display:block;font-size:11px;letter-spacing:.12em;color:var(--dim)}
.card b{display:block;margin-top:4px;font-size:26px;font-variant-numeric:tabular-nums}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:18px}
.grid section{margin-top:18px}
.bar{display:grid;grid-template-columns:170px 1fr 86px;gap:12px;align-items:center;margin:7px 0}
.bar .track{height:12px;border-radius:6px;background:var(--line);overflow:hidden}
.bar .fill{display:block;height:100%;border-radius:6px;background:currentColor;min-width:3px}
.bar .num{text-align:right;color:var(--soft);font-variant-numeric:tabular-nums}
table{width:100%;border-collapse:collapse;font-size:14px}
th{padding:6px 10px;text-align:left;font-size:11px;letter-spacing:.1em;color:var(--dim);
border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
tr:last-child td{border-bottom:0}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
td.name{max-width:320px;overflow-wrap:anywhere}
tr.control td{color:var(--dim)}
.badge{display:inline-block;margin:1px 4px 1px 0;padding:0 7px;border:1px solid currentColor;
border-radius:9px;font-size:12px;white-space:nowrap}
.dim{color:var(--dim)}.soft{color:var(--soft)}
.block_signal,.denial_phrase,.configured_status{color:var(--amber)}
.no_block_signal{color:var(--slate)}
.redirect,.body_divergence,.content_type_shift,.status_shift{color:var(--violet)}
.watch{color:var(--pink)}
.ambiguous,.auth_challenge,.retry_after{color:var(--sand)}
.rate_limited,.server_error,.transport_error,.rate_limit,.timeout,.connection_reset,
.connection_failed,.tls_error{color:var(--red)}
.skipped,.vendor_string{color:var(--dim)}
.reflected,.cache_hit{color:var(--teal)}
.latency_outlier,.inconsistent{color:var(--ember)}
.stats{display:flex;flex-wrap:wrap;gap:8px 34px;margin-bottom:12px}
.stats span{display:block;font-size:11px;letter-spacing:.12em;color:var(--dim)}
.stats b{font-variant-numeric:tabular-nums}
.chart{display:block;width:100%;height:90px}
.chart rect{fill:currentColor}
.filters input{position:absolute;opacity:0;pointer-events:none}
.filters label{display:inline-block;margin:0 6px 10px 0;padding:3px 12px;border:1px solid var(--line);
border-radius:14px;color:var(--soft);font-size:13px;cursor:pointer;user-select:none}
.filters label:hover{border-color:var(--dim)}
.filters input:checked+label{border-color:var(--ember);color:var(--ember)}
.filters input:focus-visible+label{outline:2px solid var(--ember);outline-offset:2px}
#f-notable:checked~.rows tr.row:not(.nb),#f-unmet:checked~.rows tr.row:not(.unmet),
#f-block_signal:checked~.rows tr.row:not(.r-block_signal),
#f-no_block_signal:checked~.rows tr.row:not(.r-no_block_signal),
#f-redirect:checked~.rows tr.row:not(.r-redirect),
#f-ambiguous:checked~.rows tr.row:not(.r-ambiguous),
#f-rate_limited:checked~.rows tr.row:not(.r-rate_limited),
#f-server_error:checked~.rows tr.row:not(.r-server_error),
#f-transport_error:checked~.rows tr.row:not(.r-transport_error),
#f-skipped:checked~.rows tr.row:not(.r-skipped){display:none}
tr.unmet td:first-child{box-shadow:inset 3px 0 0 var(--ember)}
@media print{.filters input,.filters label{display:none}.rows tr.row{display:table-row!important}}
footer{margin-top:26px;color:var(--dim);font-size:13px}
@media print{body{background:#fff}section,.card,.boundary{break-inside:avoid}}
"""


def _e(value, empty="—"):
    return escape(empty if value in (None, "") else str(value), quote=True)


def _css(code):
    """A class name only when the value is one this module styles."""
    if str(code).startswith("watch_"):
        return "watch"
    return code if code in RESULTS or code in SIGNAL_LABELS else "dim"


def _codes(row):
    return [code for code in str(row.get("signals") or "").split(";") if code]


def _badges(codes):
    return "".join(
        f'<span class="badge {_css(code)}">{_e(signal_label(code))}</span>' for code in codes
    )


def _result(result):
    name = result or "skipped"
    return f'<span class="{_css(name)}">{GLYPHS.get(name, "·")} {_e(name)}</span>'


def _table(headers, lines, numeric=()):
    head = "".join(f'<th class="n">{_e(h)}</th>' if h in numeric else f"<th>{_e(h)}</th>" for h in headers)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(lines)}</tbody></table>"


def _bars(counts, total):
    out = []
    for name, count in counts:
        share = 100 * count / total if total else 0
        out.append(
            f'<div class="bar {_css(name)}"><span>{GLYPHS.get(name, "")} {_e(name)}</span>'
            f'<span class="track"><span class="fill" style="width:{share:.1f}%"></span></span>'
            f'<span class="num">{count} · {share:.0f}%</span></div>'
        )
    return "".join(out)


def _evidence(rows):
    lines = []
    for row in rows:
        control = row.get("phase") == "baseline"
        similarity = row.get("similarity")
        result = row.get("result") if row.get("result") in RESULTS else "skipped"
        classes = ["row", "control" if control else "probe", f"r-{result}"]
        if is_notable(row):
            classes.append("nb")
        if row.get("expectation") == "unmet":
            classes.append("unmet")
        attempts = row.get("attempts")
        repeats = f' <span class="dim">{_e(row.get("attempts_agree"))}/{_e(attempts)} agree</span>' if attempts else ""
        lines.append(
            f'<tr class="{" ".join(classes)}">'
            f'<td class="n">{_e(row.get("id"))}</td>'
            f'<td class="name">{"neutral control" if control else _e(row.get("name"))}'
            f'<br><span class="dim">{_e(row.get("category"))}</span></td>'
            f'<td class="mono">{_e(row.get("method"))}</td>'
            f'<td class="n">{_e(row.get("status"))}</td>'
            f"<td>{_result(row.get('result'))}</td>"
            f'<td>{_e(COMPARISONS.get(row.get("comparison"), row.get("comparison")))}</td>'
            f'<td class="n">{"—" if similarity is None else f"{similarity * 100:.0f}%"}</td>'
            f'<td class="n">{_e(row.get("response_group"))}</td>'
            f'<td class="n">{_e(row.get("elapsed_ms"))}</td>'
            f"<td>{_badges(_codes(row)) or '<span class=dim>—</span>'}{repeats}</td></tr>"
        )
    headers = ("#", "Probe", "Delivery", "HTTP", "Observation", "Baseline", "Similar", "Group", "ms", "Signals")
    return _table(headers, lines, numeric=("#", "HTTP", "Similar", "Group", "ms"))


def _filtered_evidence(rows):
    """The evidence table with filter buttons that work without any script."""
    shown = rows[:ROW_LIMIT]
    notable = sum(is_notable(row) for row in shown)
    counts = Counter(row.get("result") if row.get("result") in RESULTS else "skipped" for row in shown)
    unmet = sum(row.get("expectation") == "unmet" for row in shown)
    filters = [("notable", f"Notable {notable}")] if notable else []
    filters.append(("all", f"All {len(shown)}"))
    filters += [(name, f"{GLYPHS[name]} {name.replace('_', ' ')} {counts[name]}") for name in RESULTS if counts[name]]
    if unmet:
        filters.append(("unmet", f"Unmet expectations {unmet}"))
    controls = "".join(
        f'<input type="radio" name="filter" id="f-{name}"{" checked" if index == 0 else ""}>'
        f'<label for="f-{name}">{_e(label)}</label>'
        for index, (name, label) in enumerate(filters)
    )
    cut = (
        f'<p class="dim">The first {ROW_LIMIT} of {len(rows)} rows are shown; the CSV has every row.</p>'
        if len(rows) > ROW_LIMIT
        else ""
    )
    return (
        f'<section class="filters"><h2>Evidence · {len(rows)} rows</h2>{controls}'
        f'<div class="rows">{_evidence(shown)}</div>{cut}</section>'
    )


def _ms(value):
    """Milliseconds without scientific notation."""
    return f"{value:.0f}" if value >= 100 or float(value).is_integer() else f"{value:.1f}"


def _latency(probes, width=150):
    """Per-probe response time as an inline chart, scaled from zero."""
    timed = [(row["elapsed_ms"], row.get("result")) for row in probes if isinstance(row.get("elapsed_ms"), (int, float))]
    timed = [(ms, result) for ms, result in timed if ms == ms and 0 <= ms < 1e9]
    if not timed:
        return ""
    values = sorted(ms for ms, _ in timed)
    size = max(1, -(-len(timed) // width))
    bars = [max(timed[start : start + size]) for start in range(0, len(timed), size)]
    peak = max(values) or 1
    step = 600 / len(bars)
    rects = "".join(
        f'<rect class="{_css(result or "skipped")}" x="{index * step:.2f}" y="{80 - max(1.5, 78 * ms / peak):.1f}" '
        f'width="{max(0.6, step - 1):.2f}" height="{max(1.5, 78 * ms / peak):.1f}" rx="1"/>'
        for index, (ms, result) in enumerate(bars)
    )
    stats = (
        ("MIN", values[0]),
        ("MEDIAN", values[len(values) // 2]),
        ("P95", values[min(len(values) - 1, int(len(values) * 0.95))]),
        ("MAX", values[-1]),
    )
    cells = "".join(f"<div><span>{label}</span><b>{_ms(value)} ms</b></div>" for label, value in stats)
    return (
        f'<section><h2>Latency · per probe, in request order</h2><div class="stats">{cells}</div>'
        f'<svg class="chart" viewBox="0 0 600 80" preserveAspectRatio="none" role="img" '
        f'aria-label="Response time per probe row ({len(timed)}), from {_ms(values[0])} to {_ms(values[-1])} ms">'
        f"{rects}</svg></section>"
    )


def _matrix(probes):
    methods = list(dict.fromkeys(str(row.get("method") or "—") for row in probes))
    categories = list(dict.fromkeys(str(row.get("category") or "—") for row in probes))
    cells = {}
    for row in probes:
        key = (str(row.get("category") or "—"), str(row.get("method") or "—"))
        cells.setdefault(key, Counter())[row.get("result") or "skipped"] += 1
    hidden = max(0, len(categories) - MATRIX_ROWS), max(0, len(methods) - MATRIX_COLUMNS)
    categories, methods = categories[:MATRIX_ROWS], methods[:MATRIX_COLUMNS]
    lines = []
    for category in categories:
        line = f'<td class="name">{_e(category)}</td>'
        for method in methods:
            tally = cells.get((category, method), {})
            marks = " ".join(
                f'<span class="{name}">{GLYPHS[name]}{tally[name]}</span>' for name in RESULTS if tally.get(name)
            )
            line += f"<td>{marks or '<span class=dim>–</span>'}</td>"
        lines.append(f"<tr>{line}</tr>")
    more = (
        f'<p class="dim">{hidden[0]} more categories and {hidden[1]} more deliveries are in the CSV.</p>'
        if any(hidden)
        else ""
    )
    return _table(("Category", *methods), lines) + more


def _deliveries(rows, limit=60):
    differing = delivery_differences(rows)
    if not differing:
        return ""
    methods = list(dict.fromkeys(method for item in differing for method in item["states"]))[:MATRIX_COLUMNS]
    lines = []
    for item in differing[:limit]:
        line = f'<td class="name">{_e(item["name"])}</td>'
        for method in methods:
            state = item["states"].get(method)
            if state is None:
                line += "<td><span class=dim>–</span></td>"
            else:
                css = state[1] if state[1] in RESULTS else "dim"
                line += f'<td><span class="{css}">{GLYPHS.get(state[1], "?")} {_e(state[0])}</span></td>'
        lines.append(f"<tr>{line}</tr>")
    more = f'<p class="dim">{len(differing) - limit} more inputs are in the JSON export.</p>' if len(differing) > limit else ""
    return (
        f"<section><h2>Same input, different outcome by delivery · {len(differing)} inputs</h2>"
        '<p class="dim">These inputs were not answered with the same status and result on every '
        f"delivery. The cause is not inferred.</p>{_table(('Probe', *methods), lines)}{more}</section>"
    )


def _groups(rows, limit=12):
    groups = {}
    for row in rows:
        if row.get("response_group"):
            groups.setdefault(str(row["response_group"]), []).append(row)
    if not groups:
        return ""
    ordered = sorted(groups.items(), key=lambda item: (-len(item[1]), len(item[0]), item[0]))
    lines = []
    for label, members in ordered[:limit]:
        names = list(dict.fromkeys(str(row.get("name")) for row in members if row.get("phase") != "baseline"))
        seen = ", ".join(names[:4]) + (f" +{len(names) - 4}" if len(names) > 4 else "")
        controls = sum(row.get("phase") == "baseline" for row in members)
        lines.append(
            f'<tr><td class="mono latency_outlier">{_e(label)}</td>'
            f'<td class="n">{_e(members[0].get("status"))}</td>'
            f'<td class="n">{_e(members[0].get("body_bytes_sampled") or 0)}</td>'
            f'<td class="n">{len(members)}</td><td class="n">{controls or "–"}</td>'
            f'<td class="name soft">{_e(seen, "controls only")}</td></tr>'
        )
    more = f'<p class="dim">{len(ordered) - limit} smaller groups are in the CSV.</p>' if len(ordered) > limit else ""
    table = _table(
        ("Group", "HTTP", "Bytes", "Rows", "Controls", "Seen for"),
        lines,
        numeric=("HTTP", "Bytes", "Rows", "Controls"),
    )
    return (
        f"<section><h2>Response groups · {len(groups)} distinct</h2>"
        '<p class="dim">Rows in one group received the same status and an identical complete body '
        f"sample. Sizes and counts only; no content is stored.</p>{table}{more}</section>"
    )


def _changes(changes, limit=200):
    if changes is None:
        return ""
    entries = []
    for item in changes["changed"]:
        parts = []
        for name, (before, after) in item["deltas"].items():
            parts.append(f'<span class="dim">{_e(name)}</span> {_e(before)} → <b>{_e(after)}</b>')
        entries.append((item["row"], "<br>".join(parts)))
    entries += [(row, '<span class="dim">not in previous run</span>') for row in changes["added"]]
    entries += [(row, '<span class="dim">missing from this run</span>') for row in changes["removed"]]
    lines = [
        f'<tr><td class="name">{"neutral control" if row.get("phase") == "baseline" else _e(row.get("name"))}'
        f'</td><td class="mono">{_e(row.get("method"))}</td><td>{change}</td></tr>'
        for row, change in entries[:limit]
    ]
    head = (
        f"<p>Changed <b>{len(changes['changed'])}</b> · added <b>{len(changes['added'])}</b> · removed "
        f"<b>{len(changes['removed'])}</b> · unchanged <b>{changes['unchanged']}</b>. "
        '<span class="dim">The cause of a change is not inferred.</span></p>'
    )
    if changes.get("controls_unpaired"):
        head += (
            f'<p class="dim">{changes["controls_unpaired"]} control rows have no counterpart '
            "and are not compared.</p>"
        )
    table = _table(("Probe", "Delivery", "Change"), lines) if lines else ""
    more = f'<p class="dim">{len(entries) - limit} more changes are in the JSON export.</p>' if len(entries) > limit else ""
    return f"<section><h2>Changes since the previous run</h2>{head}{table}{more}</section>"


def _expectations(checks, limit=200):
    if checks is None:
        return ""
    lines = [
        f'<tr><td class="name">{_e(item["row"].get("name"))}</td>'
        f'<td class="mono">{_e(item["row"].get("method"))}</td>'
        f'<td class="soft">{_e(describe(item["rule"]))}</td>'
        f'<td class="latency_outlier">{_e(item["observed"])}</td></tr>'
        for item in checks["unmet"][:limit]
    ]
    lines += [
        f'<tr><td class="name">{_e(selector(rule))}</td><td class="dim">—</td>'
        f'<td class="soft">{_e(describe(rule))}</td><td class="dim">no row to check</td></tr>'
        for rule in checks["unmatched"][:limit]
    ]
    head = (
        f"<p>Met <b>{checks['met']}</b> · unmet <b>{len(checks['unmet'])}</b> · rules without a matching "
        f"row <b>{len(checks['unmatched'])}</b>. <span class=\"dim\">An unmet expectation says the response "
        "differed from what was written, not why.</span></p>"
    )
    table = _table(("Probe", "Delivery", "Expected", "Observed"), lines) if lines else ""
    return f"<section><h2>Expectations</h2>{head}{table}</section>"


def html_report(config, outcome, changes=None, ruleset=None):
    """The whole report as one HTML document string."""
    rows = outcome["rows"]
    probes = [row for row in rows if row.get("phase") != "baseline"]
    results = Counter(row.get("result") or "skipped" for row in probes)
    signals = Counter(code for row in rows for code in _codes(row))
    notable = [row for row in rows if is_notable(row)]
    meanings = {code: meaning for code, _, meaning in signal_reference(ruleset)}
    if outcome.get("offline") and ruleset is None:
        # The thresholds of a saved run are not in its CSV; do not print the defaults as if they were.
        meanings.update(OFFLINE_MEANINGS)
    for code in signals:
        if code.startswith("watch_"):
            meanings.setdefault(code, "A phrase listed under watch_phrases in the run's rules file is in the sampled body. Informational.")
    cards = (
        ("PROBES", len(probes), ""),
        ("CONTROLS", len(rows) - len(probes), "no_block_signal"),
        ("BLOCK SIGNALS", results["block_signal"], "block_signal"),
        ("DIVERGENCES", sum("body_divergence" in _codes(row) for row in probes), "body_divergence"),
        ("REFLECTED", sum("reflected" in _codes(row) for row in probes), "reflected"),
        ("NOTABLE ROWS", len(notable), "latency_outlier"),
    )
    if outcome.get("offline"):
        run = "<li>Rendered from a saved results CSV; <b>nothing was sent</b></li>"
    else:
        run = (
            f"<li>Stop reason <b>{_e(outcome['stop_reason'].replace('_', ' '))}</b></li>"
            f"<li>Requests <b>{_e(outcome['requests'])}</b> of {_e(outcome['planned'])} planned</li>"
            f"<li>Elapsed <b>{outcome['elapsed_seconds']:.2f}s</b></li>"
        )
    signal_lines = [
        f'<tr><td><span class="badge {_css(code)}">{_e(signal_label(code))}</span></td>'
        f'<td class="n">{count}</td><td class="soft">{_e(meanings.get(code), "")}</td></tr>'
        for code, count in signals.most_common()
    ]
    signal_block = (
        _table(("Signal", "Rows", "What it means"), signal_lines, numeric=("Rows",))
        if signal_lines
        else '<p class="dim">No additional signals observed.</p>'
    )
    parts = [
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta name="referrer" content="no-referrer">',
        f"<title>Firestorm {_e(VERSION)} observation report</title>",
        f"<style>{STYLE}</style></head><body><main>",
        "<header><h1>FIRESTORM</h1>",
        f'<p class="sub">HTTP response observatory · authorized labs · {_e(VERSION)}</p>',
        f'<ul class="meta"><li>Endpoint <code>{_e(config.url)}</code></li>{run}</ul></header>',
        f'<p class="headline">{_e(headline(rows))}</p>',
        '<div class="boundary"><strong>UNCONFIRMED.</strong> HTTP status, denial text, reflection, header '
        "and baseline differences are observations. Confirmed WAF blocks: not measured. Confirmed "
        "exploits: not measured. There is no effectiveness score, because HTTP observations cannot "
        "measure WAF strength.</div>",
        '<div class="cards">',
        *(f'<div class="card"><span>{label}</span><b class="{css}">{value}</b></div>' for label, value, css in cards),
        "</div>",
        '<div class="grid">',
        f"<section><h2>Observation distribution</h2>{_bars(results.most_common(), len(probes))}</section>",
        f"<section><h2>Signals</h2>{signal_block}</section>",
        "</div>",
        _latency(probes),
        f"<section><h2>Coverage matrix · category × delivery</h2>{_matrix(probes)}</section>" if probes else "",
        _deliveries(rows),
        _groups(rows),
        _changes(changes),
        _expectations(outcome.get("expectations")),
        _filtered_evidence(rows),
        "<footer>This file contains no response bodies, no scripts and loads nothing from the network. "
        "Result glyphs: ⚑ block signal · no block signal ↪ redirect ? ambiguous ⨯ rate limited "
        "✖ server error ⚡ transport error ⊘ skipped.</footer>",
        "</main></body></html>",
    ]
    return "\n".join(part for part in parts if part) + "\n"
