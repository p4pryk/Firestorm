"""Firestorm console: gradient branding, a live observation dashboard and a
rich evidence report. Every rendered value is an observation, never a verdict."""

import statistics
from collections import Counter, deque
from dataclasses import dataclass
from pathlib import Path

from rich import box
from rich.align import Align
from rich.console import Console, Group
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text

from .engine import VERSION, deliveries
from .expectations import MAX_EXPECTATIONS, describe, evaluate, selector, snapshot, snapshot_json
from .history import delivery_differences, diff_runs, headline, is_notable, json_report, markdown_report
from .html_report import OFFLINE_MEANINGS, html_report
from .junit import junit_report
from .rules import signal_label, signal_reference
from .runner import ScanConfig, csv_text, planned_requests, run_scan, schedule

# Ember-on-slate palette. Hue AND glyph both carry meaning so the observation is
# legible without color (--plain) and for colour-vision-deficient readers.
COLORS = {
    "block_signal": "#f7b955",
    "no_block_signal": "#8aa0bd",
    "redirect": "#a69af8",
    "ambiguous": "#d1a35f",
    "rate_limited": "#f26d5b",
    "server_error": "#f26d5b",
    "transport_error": "#f26d5b",
    "skipped": "#7b879a",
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
LABELS = {
    "same_sample": "same sample",
    "different_sample": "different sample",
    "baseline_inconclusive": "control inconclusive",
    "incomplete_sample": "incomplete sample",
    "unavailable": "control unavailable",
    "not_collected": "no control",
    "control": "neutral control",
}
# Accent used for signal badges; falls back to a neutral slate.
SIGNAL_STYLE = {
    "denial_phrase": "#f7b955",
    "configured_status": "#f7b955",
    "reflected": "#6fd3c3",
    "body_divergence": "#a69af8",
    "content_type_shift": "#a69af8",
    "status_shift": "#a69af8",
    "latency_outlier": "#f29e4c",
    "inconsistent": "#f29e4c",
    "auth_challenge": "#d1a35f",
    "retry_after": "#d1a35f",
    "vendor_string": "#7b879a",
    "cache_hit": "#6fd3c3",
    "timeout": "#f26d5b",
    "connection_reset": "#f26d5b",
    "connection_failed": "#f26d5b",
    "tls_error": "#f26d5b",
    "redirect": "#a69af8",
    "rate_limit": "#f26d5b",
    "server_error": "#f26d5b",
}


def _signal_style(code):
    return SIGNAL_STYLE.get(code, "#e58fb1" if code.startswith("watch_") else "#7b879a")


EMBER = "#ff825b"
SURFACE = "#384352"
BLOCKS = " ▁▂▃▄▅▆▇█"


BANNER = r"""    ______________  _____________________  ____  __  ___
   / ____/  _/ __ \/ ____/ ___/_  __/ __ \/ __ \/  |/  /
  / /_   / // /_/ / __/  \__ \ / / / / / / /_/ / /|_/ /
 / __/ _/ // _, _/ /___ ___/ // / / /_/ / _, _/ /  / /
/_/   /___/_/ |_/_____//____//_/  \____/_/ |_/_/  /_/"""


def _banner_art(width):
    if width < 76:
        return Text("F I R E S T O R M", style="bold " + EMBER)
    art = Text()
    gradient = ("#ff825b", "#fb9560", "#f5a564", "#efb36b", "#e8c079")
    for line, color in zip(BANNER.splitlines(), gradient):
        art.append(line + "\n", style="bold " + color)
    art.rstrip()
    return Align.center(art)


def banner_panel(width):
    return Panel(
        _banner_art(width),
        title=f"FIRESTORM / {VERSION}",
        title_align="left",
        subtitle="HTTP RESPONSE OBSERVATORY / AUTHORIZED LABS",
        subtitle_align="left",
        border_style=EMBER,
        padding=(1, 2),
    )


def print_banner(console):
    console.print(banner_panel(console.width))


# ---------------------------------------------------------------------------
# small rendering helpers
# ---------------------------------------------------------------------------
def _hbar(value, peak, width):
    """A smooth unicode bar, scaled to ``peak`` over ``width`` cells."""
    if peak <= 0 or width <= 0:
        return ""
    units = (value / peak) * width
    full = int(units)
    remainder = units - full
    bar = "█" * full
    if full < width and remainder > 0:
        bar += "▏▎▍▌▋▊▉"[min(6, int(remainder * 8))]
    return bar


SPARK_WIDTH = 40
AUTO_TABLE_ROWS = 150
MATRIX_ROWS, MATRIX_COLUMNS = 40, 12


def _buckets(values, width=SPARK_WIDTH):
    """Downsample to at most ``width`` points, keeping each bucket's peak."""
    if len(values) <= width:
        return list(values)
    size = -(-len(values) // width)
    return [max(values[start : start + size]) for start in range(0, len(values), size)]


def _sparkline(values):
    values = _buckets(values)
    if not values:
        return ""
    # Scale from zero so that 2 ms against 3 ms does not look like a spike.
    high = max(values) or 1
    return "".join(BLOCKS[1 + int(max(value, 0) / high * (len(BLOCKS) - 2))] for value in values)


def _signal_badges(signals):
    text = Text()
    for code in [part for part in (signals or "").split(";") if part]:
        if len(text):
            text.append(" ")
        text.append(f"{signal_label(code)}", style=_signal_style(code))
    return text if len(text) else Text("—", style="#55606f")


def _status_cell(status):
    if status is None:
        return Text("—", style="#55606f")
    code = int(status)
    if code == 429:
        glyph, style = "⨯", "#f26d5b"
    elif 500 <= code <= 599:
        glyph, style = "✖", "#f26d5b"
    elif 300 <= code <= 399:
        glyph, style = "↪", "#a69af8"
    elif 400 <= code <= 499:
        glyph, style = "◆", "#d1a35f"
    else:
        glyph, style = "●", "#8aa0bd"
    return Text(f"{glyph} {code}", style=style)


# ---------------------------------------------------------------------------
# report panels
# ---------------------------------------------------------------------------
def summary_cards(probes, controls, elapsed):
    counts = Counter(row["result"] for row in probes)
    divergent = sum(1 for row in probes if "body_divergence" in (row.get("signals") or ""))
    reflected = sum(1 for row in probes if "reflected" in (row.get("signals") or ""))
    cards = [
        ("PROBES", str(len(probes)), "#e4e9f0"),
        ("CONTROLS", str(len(controls)), "#8aa0bd"),
        ("BLOCK SIGNALS", str(counts["block_signal"]), COLORS["block_signal"]),
        ("DIVERGENCES", str(divergent), "#a69af8"),
        ("REFLECTED", str(reflected), "#6fd3c3"),
        ("ELAPSED", f"{elapsed:.2f}s" if elapsed is not None else "—", "#d1a35f"),
    ]
    grid = Table.grid(expand=True, padding=(0, 1))
    for _ in cards:
        grid.add_column(justify="center", ratio=1)
    grid.add_row(*[Text(label, style="bold #93a2b7") for label, _, _ in cards])
    grid.add_row(*[Text(value, style=f"bold {color}") for _, value, color in cards])
    return Panel(grid, border_style=SURFACE, padding=(1, 1), title="RUN SUMMARY", title_align="left")


def distribution_panel(probes, width):
    counts = Counter(row["result"] for row in probes)
    order = [key for key in COLORS if counts.get(key)]
    if not order:
        return Panel(Text("No probe observations recorded.", style="#7b879a"), border_style=SURFACE)
    peak = max(counts[key] for key in order)
    total = sum(counts.values())
    bar_width = max(10, min(44, width - 42))
    grid = Table.grid(expand=True, padding=(0, 1))
    grid.add_column(no_wrap=True)
    grid.add_column(no_wrap=True)
    grid.add_column(justify="right", no_wrap=True)
    for key in order:
        label = Text(f"{GLYPHS[key]} {key}", style=COLORS[key])
        bar = Text(_hbar(counts[key], peak, bar_width), style=COLORS[key])
        pct = 100 * counts[key] / total if total else 0
        grid.add_row(label, bar, Text(f"{counts[key]:>3}  {pct:4.0f}%", style="#c6cedb"))
    return Panel(grid, border_style=SURFACE, title="OBSERVATION DISTRIBUTION", title_align="left", padding=(1, 2))


def latency_panel(probes):
    times = [row["elapsed_ms"] for row in probes if row.get("elapsed_ms")]
    if not times:
        return Panel(Text("No timing samples.", style="#7b879a"), border_style=SURFACE, title="LATENCY")
    ordered = sorted(times)
    p95 = ordered[min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))]
    stats = Table.grid(expand=True, padding=(0, 1))
    for _ in range(4):
        stats.add_column(justify="center", ratio=1)
    stats.add_row(*[Text(h, style="bold #93a2b7") for h in ("MIN", "MEDIAN", "P95", "MAX")])
    stats.add_row(
        Text(f"{min(times)}ms", style="bold #8aa0bd"),
        Text(f"{round(statistics.median(times))}ms", style="bold #e4e9f0"),
        Text(f"{p95}ms", style="bold #d1a35f"),
        Text(f"{max(times)}ms", style="bold #f29e4c"),
    )
    spark = Text(_sparkline(times), style=EMBER)
    return Panel(
        Group(stats, Text(""), Align.center(spark)),
        border_style=SURFACE,
        title="LATENCY  /  PER-PROBE SPARKLINE" if len(times) <= SPARK_WIDTH else "LATENCY  /  PEAK PER BUCKET",
        title_align="left",
        padding=(1, 2),
    )


def signals_panel(rows):
    tally = Counter()
    for row in rows:
        for code in [part for part in (row.get("signals") or "").split(";") if part]:
            tally[code] += 1
    if not tally:
        return Panel(Text("No additional signals observed.", style="#7b879a"), border_style=SURFACE, title="SIGNALS")
    grid = Table.grid(expand=True, padding=(0, 2))
    grid.add_column(no_wrap=True)
    grid.add_column(justify="right", no_wrap=True)
    for code, count in tally.most_common():
        grid.add_row(
            Text(f"● {signal_label(code)}", style=_signal_style(code)),
            Text(str(count), style="#c6cedb"),
        )
    return Panel(
        grid,
        border_style=SURFACE,
        title="SIGNALS OBSERVED  (unconfirmed)",
        title_align="left",
        padding=(1, 2),
    )


def groups_panel(rows, limit=8):
    """Which rows received byte-identical responses. Sizes and counts only, no content."""
    groups = {}
    for row in rows:
        label = row.get("response_group")
        if label:
            groups.setdefault(label, []).append(row)
    if not groups:
        return None
    ordered = sorted(groups.items(), key=lambda item: (-len(item[1]), len(item[0]), item[0]))
    peak = len(ordered[0][1])
    shared = sum(len(members) > 1 for members in groups.values())
    table = Table(box=None, expand=True, padding=(0, 2), header_style="bold #93a2b7")
    table.add_column("GROUP", no_wrap=True, style="bold " + EMBER)
    table.add_column("HTTP", no_wrap=True)
    table.add_column("BYTES", justify="right", no_wrap=True, style="#aeb7c6")
    table.add_column("ROWS", no_wrap=True)
    table.add_column("CONTROLS", justify="right", no_wrap=True, style="#8aa0bd")
    table.add_column("SEEN FOR", ratio=1, no_wrap=True, overflow="ellipsis")
    for label, members in ordered[:limit]:
        first = members[0]
        controls = sum(row.get("phase") == "baseline" for row in members)
        names = list(dict.fromkeys(str(row.get("name")) for row in members if row.get("phase") != "baseline"))
        seen = ", ".join(names[:3]) + (f" +{len(names) - 3}" if len(names) > 3 else "")
        bar = Text(_hbar(len(members), peak, 16), style=EMBER)
        bar.append(f" {len(members)}", style="#c6cedb")
        table.add_row(
            label,
            _status_cell(first.get("status")),
            str(first.get("body_bytes_sampled") or 0),
            bar,
            str(controls) if controls else "–",
            Text(seen or "controls only", style="#aeb7c6" if seen else "#7b879a"),
        )
    body = [table]
    if len(ordered) > limit:
        body.append(Text(f"  … {len(ordered) - limit} smaller groups are in the CSV", style="#7b879a"))
    return Panel(
        Group(*body),
        border_style=SURFACE,
        title=f"RESPONSE GROUPS  /  {len(groups)} distinct, {shared} shared by more than one row",
        title_align="left",
        padding=(1, 2),
    )


def matrix_panel(probes):
    """Category x delivery grid: which observations each combination produced."""
    methods = list(dict.fromkeys(str(row.get("method") or "—") for row in probes))
    categories = list(dict.fromkeys(str(row.get("category") or "—") for row in probes))
    cells = {}
    for row in probes:
        key = (str(row.get("category") or "—"), str(row.get("method") or "—"))
        cells.setdefault(key, Counter())[row.get("result") or "skipped"] += 1
    # A saved file can name thousands of categories and deliveries; the grid stays bounded.
    hidden = max(0, len(categories) - MATRIX_ROWS), max(0, len(methods) - MATRIX_COLUMNS)
    categories, methods = categories[:MATRIX_ROWS], methods[:MATRIX_COLUMNS]
    table = Table(box=None, expand=True, padding=(0, 2), header_style="bold #93a2b7")
    table.add_column("CATEGORY", no_wrap=True, overflow="ellipsis", style="#c6cedb")
    for method in methods:
        table.add_column(method, no_wrap=True)
    if any(hidden):
        table.caption = f"{hidden[0]} more categories and {hidden[1]} more deliveries are in the CSV."
    for category in categories:
        line = [Text(category)]
        for method in methods:
            tally = cells.get((category, method))
            cell = Text()
            for result in COLORS:
                if tally and tally.get(result):
                    cell.append(f"{GLYPHS[result]}{tally[result]} ", style=COLORS[result])
            cell.rstrip()
            line.append(cell if len(cell) else Text("–", style="#55606f"))
        table.add_row(*line)
    return Panel(
        table,
        border_style=SURFACE,
        title="COVERAGE MATRIX  /  CATEGORY × DELIVERY",
        title_align="left",
        padding=(1, 2),
    )


def deliveries_panel(rows, limit=12):
    """Inputs that were not answered the same way on every delivery."""
    differing = delivery_differences(rows)
    if not differing:
        return None
    methods = list(dict.fromkeys(method for item in differing for method in item["states"]))[:MATRIX_COLUMNS]
    table = Table(box=None, expand=True, padding=(0, 2), header_style="bold #93a2b7")
    table.add_column("PROBE", no_wrap=True, overflow="ellipsis", ratio=1, style="#c6cedb")
    for method in methods:
        table.add_column(method, no_wrap=True)
    for item in differing[:limit]:
        cells = []
        for method in methods:
            state = item["states"].get(method)
            if state is None:
                cells.append(Text("–", style="#55606f"))
            else:
                cells.append(Text(f"{GLYPHS.get(state[1], '?')} {state[0]}", style=COLORS.get(state[1], "#7b879a")))
        table.add_row(Text(str(item["name"] or "—")), *cells)
    body = [table]
    if len(differing) > limit:
        body.append(Text(f"  … {len(differing) - limit} more inputs are in the JSON and Markdown exports", style="#7b879a"))
    return Panel(
        Group(*body),
        border_style=SURFACE,
        title=f"SAME INPUT, DIFFERENT OUTCOME BY DELIVERY  /  {len(differing)} inputs  (cause not inferred)",
        title_align="left",
        padding=(1, 2),
    )


def changes_panel(changes, limit=30):
    """What differs from an earlier CSV. The cause of a change is never inferred."""
    head = Text(
        f"changed {len(changes['changed'])}   ·   added {len(changes['added'])}   ·   "
        f"removed {len(changes['removed'])}   ·   unchanged {changes['unchanged']}",
        style="bold #e4e9f0",
    )
    if changes.get("controls_unpaired"):
        head.append(
            f"\n{changes['controls_unpaired']} control rows have no counterpart and are not compared.",
            style="#7b879a",
        )
    table = Table(box=None, expand=True, padding=(0, 2), header_style="bold #93a2b7")
    table.add_column("PROBE", no_wrap=True, overflow="ellipsis", ratio=2)
    table.add_column("DELIVERY", no_wrap=True)
    table.add_column("CHANGE", ratio=5)
    entries = [(item["row"], item["deltas"]) for item in changes["changed"]]
    entries += [(row, {"": ("not in previous run", "")}) for row in changes["added"]]
    entries += [(row, {"": ("missing from this run", "")}) for row in changes["removed"]]
    for row, deltas in entries[:limit]:
        change = Text()
        for name, (before, after) in deltas.items():
            if len(change):
                change.append("   ")
            if not name:
                change.append(before, style="#7b879a")
                continue
            if name == "signals":
                old, new = set(filter(None, before.split(";"))), set(filter(None, after.split(";")))
                for code in sorted(new - old):
                    change.append(f"+{signal_label(code)} ", style=_signal_style(code))
                for code in sorted(old - new):
                    change.append(f"−{signal_label(code)} ", style="#7b879a")
                change.rstrip()
                continue
            change.append(f"{name} ", style="#7b879a")
            change.append(before or "—", style="#aeb7c6")
            change.append(" → ", style="#55606f")
            change.append(after or "—", style="bold " + COLORS.get(after, "#e4e9f0"))
        name = "neutral control" if row.get("phase") == "baseline" else str(row.get("name") or "—")
        table.add_row(Text(name), Text(str(row.get("method") or "—"), style="#aeb7c6"), change)
    body = [head]
    if entries:
        body += [Text(""), table]
    if len(entries) > limit:
        body.append(Text(f"… {len(entries) - limit} more in the JSON export", style="#7b879a"))
    return Panel(
        Group(*body),
        border_style=EMBER if entries else SURFACE,
        title="CHANGES SINCE PREVIOUS RUN  (cause not inferred)",
        title_align="left",
        padding=(1, 2),
    )


def evidence_table(rows, width):
    compact = width < 100
    table = Table(box=box.SIMPLE_HEAD, expand=True, padding=(0, 1), header_style="bold #93a2b7")
    table.add_column("#", justify="right", no_wrap=True, style="#55606f")
    table.add_column(
        "PROBE" if compact else "PHASE / PROBE",
        no_wrap=True,
        overflow="ellipsis",
        ratio=1 if compact else None,
        max_width=None if compact else 34,
    )
    table.add_column("DELIVERY", no_wrap=True)
    table.add_column("HTTP", no_wrap=True)
    table.add_column("OBSERVATION", no_wrap=True)
    table.add_column("BASELINE", no_wrap=True)
    if not compact:
        table.add_column("GRP", no_wrap=True, style="bold " + EMBER)
        table.add_column("SIGNALS", ratio=1)
    last_category = None
    for row in rows:
        is_control = row.get("phase") == "baseline"
        category = row.get("category")
        # Section breaks track probe categories; a shared control belongs with the
        # probes that follow it, so it never forces a divider of its own.
        if not is_control:
            if last_category is not None and category != last_category:
                table.add_section()
            last_category = category
        label = (
            Text("control" if compact else "neutral control", style="#8aa0bd")
            if is_control
            else Text(str(row.get("name") or "—"), overflow="ellipsis", no_wrap=True)
        )
        result = row.get("result") or "skipped"
        observation = Text(f"{GLYPHS.get(result, '·')} {result}", style=COLORS.get(result, "#7b879a"))
        comparison = LABELS.get(row.get("comparison"), "no control")
        similarity = row.get("similarity")
        stability = row.get("control_stability")
        if row.get("comparison") == "different_sample" and row.get("status") != row.get("baseline_status"):
            # Body similarity alone would read as "nothing changed" here.
            comparison = "different status"
        if similarity is not None:
            comparison = f"{comparison}  {similarity * 100:.0f}%"
        elif is_control and stability is not None:
            comparison = f"{comparison}  stable {stability * 100:.0f}%"
        cells = [
            str(row.get("id") or ""),
            label,
            Text(str(row.get("method") or "—")),
            _status_cell(row.get("status")),
            observation,
            Text(comparison, style="#aeb7c6"),
        ]
        if not compact:
            cells.append(str(row.get("response_group") or "–"))
            shown = row.get("signals") or ""
            if comparison.startswith("different status"):
                # The BASELINE column already says it; the CSV and signals panel keep the code.
                shown = ";".join(code for code in shown.split(";") if code != "status_shift")
            badges = _signal_badges(shown)
            if row.get("attempts"):
                badges.append(f"  {row.get('attempts_agree')}/{row['attempts']} agree", style="#7b879a")
            if row.get("expectation") == "unmet":
                badges.append("  ✗ expectation unmet", style="bold " + EMBER)
            cells.append(badges)
        table.add_row(*cells)
    return table


def legend_line():
    """One-line key for the glyphs used in the evidence table."""
    text = Text("  HTTP ", style="#7b879a")
    for glyph, label, style in (
        ("●", "2xx", "#8aa0bd"),
        ("↪", "3xx", "#a69af8"),
        ("◆", "4xx", "#d1a35f"),
        ("⨯", "429", "#f26d5b"),
        ("✖", "5xx", "#f26d5b"),
    ):
        text.append(f"{glyph} {label}  ", style=style)
    text.append(" RESULT ", style="#7b879a")
    for key in ("block_signal", "no_block_signal", "ambiguous", "transport_error", "skipped"):
        text.append(f"{GLYPHS[key]} {key.replace('_', ' ')}  ", style=COLORS[key])
    text.rstrip()
    return text


def print_signal_reference(console, ruleset=None):
    """Offline reference: every signal and the thresholds currently in effect."""
    table = Table(box=box.SIMPLE_HEAD, expand=True, header_style="bold #93a2b7")
    table.add_column("SIGNAL", no_wrap=True)
    table.add_column("CSV CODE", no_wrap=True, style="#aeb7c6")
    table.add_column("WHAT WAS OBSERVED", ratio=1)
    for code, label, meaning in signal_reference(ruleset):
        table.add_row(Text(f"● {label}", style=_signal_style(code)), code, meaning)
    print_banner(console)
    console.print(table)
    console.print(boundary_panel())


def boundary_panel():
    return Panel(
        Text.from_markup(
            "[bold]UNCONFIRMED[/]  HTTP status, denial text, reflection, header and baseline differences "
            "are observations.\n"
            "Confirmed WAF blocks: not measured.   Confirmed exploits: not measured.\n"
            "No effectiveness score: HTTP observations cannot measure WAF strength."
        ),
        title="EVIDENCE BOUNDARY",
        title_align="left",
        border_style=SURFACE,
        padding=(0, 2),
    )


def expectations_panel(checks, limit=30):
    """Whether the run matched what the operator wrote down. Never a verdict."""
    unmet, unmatched = checks["unmet"], checks["unmatched"]
    head = Text(
        f"met {checks['met']}   ·   unmet {len(unmet)}   ·   "
        f"rules without a matching row {len(unmatched)}   ·   rules {checks['rules']}",
        style="bold #e4e9f0",
    )
    table = Table(box=None, expand=True, padding=(0, 2), header_style="bold #93a2b7")
    table.add_column("PROBE", no_wrap=True, overflow="ellipsis", ratio=2)
    table.add_column("DELIVERY", no_wrap=True)
    table.add_column("EXPECTED", ratio=3)
    table.add_column("OBSERVED", ratio=3)
    for item in unmet[:limit]:
        row = item["row"]
        table.add_row(
            Text(str(row.get("name") or "—")),
            Text(str(row.get("method") or "—"), style="#aeb7c6"),
            Text(describe(item["rule"]), style="#aeb7c6"),
            Text(item["observed"], style="bold " + EMBER),
        )
    for rule in unmatched[: max(0, limit - len(unmet))]:
        table.add_row(
            Text(selector(rule)),
            Text("—", style="#55606f"),
            Text(describe(rule), style="#aeb7c6"),
            Text("no row to check", style="#7b879a"),
        )
    body = [head]
    shown = len(unmet) + len(unmatched)
    if shown:
        body += [Text(""), table]
    if shown > limit:
        body.append(Text(f"… {shown - limit} more in the JSON export", style="#7b879a"))
    body.append(
        Text("An unmet expectation says the response differed from what you wrote, not why.", style="#7b879a")
    )
    return Panel(
        Group(*body),
        border_style=EMBER if shown else SURFACE,
        title="EXPECTATIONS  (your statements, checked against observations)",
        title_align="left",
        padding=(1, 2),
    )


def explain_panel(rows, row_id, ruleset=None, offline=False):
    """Everything recorded about one row, in words. ``None`` when the id is not there."""
    row = next((item for item in rows if item.get("id") == row_id), None)
    if row is None:
        return None
    control = row.get("phase") == "baseline"
    result = row.get("result") or "skipped"
    meanings = {code: meaning for code, _, meaning in signal_reference(ruleset)}
    if offline and ruleset is None:
        meanings.update(OFFLINE_MEANINGS)
    grid = Table.grid(padding=(0, 2))
    grid.add_column(no_wrap=True, style="bold #93a2b7")
    grid.add_column(ratio=1)

    def line(label, value, style="#e4e9f0"):
        grid.add_row(label, value if isinstance(value, Text) else Text(str(value), style=style))

    line("ROW", f"#{row_id}  {'neutral control' if control else row.get('name') or '—'}")
    line("CATEGORY", row.get("category") or "—", "#aeb7c6")
    line("DELIVERY", row.get("method") or "—", "#aeb7c6")
    line("HTTP", _status_cell(row.get("status")))
    line("OBSERVATION", Text(f"{GLYPHS.get(result, '·')} {result}", style=COLORS.get(result, "#7b879a")))
    line("WHY", row.get("reason") or "not recorded", "#aeb7c6")
    if not control:
        comparison = LABELS.get(row.get("comparison"), "no control")
        if row.get("baseline_status") is not None:
            comparison += f"  (control answered HTTP {row['baseline_status']})"
        if row.get("similarity") is not None:
            comparison += f"  ·  body similarity {row['similarity'] * 100:.0f}%"
        line("VS CONTROL", comparison, "#aeb7c6")
    if row.get("attempts"):
        line("REPEATS", f"{row.get('attempts_agree')} of {row['attempts']} attempts agreed", "#aeb7c6")
    if row.get("expectation"):
        line("EXPECTATION", row["expectation"], EMBER if row["expectation"] == "unmet" else "#6fd3c3")
    timing = "—" if row.get("elapsed_ms") is None else f"{row['elapsed_ms']:g} ms"
    sampled = f"{row.get('body_bytes_sampled') or 0} bytes sampled"
    line("RESPONSE", f"{timing}  ·  {sampled}{' (truncated)' if row.get('body_truncated') else ''}", "#aeb7c6")
    group = row.get("response_group")
    if group:
        mates = [item for item in rows if item.get("response_group") == group and item is not row]
        names = list(dict.fromkeys("neutral control" if m.get("phase") == "baseline" else str(m.get("name")) for m in mates))
        shown = ", ".join(names[:5]) + (f" +{len(names) - 5}" if len(names) > 5 else "")
        text = f"{group}  ·  same status and body sample as {len(mates)} other rows"
        line("GROUP", text + (f": {shown}" if shown else ""), "#aeb7c6")
    codes = [code for code in (row.get("signals") or "").split(";") if code]
    for index, code in enumerate(codes):
        meaning = meanings.get(code) or (
            "A phrase listed under watch_phrases in the run's rules file is in the sampled body."
            if code.startswith("watch_")
            else "No description for this code in this version."
        )
        text = Text(f"● {signal_label(code)}  ", style=_signal_style(code))
        text.append(meaning, style="#aeb7c6")
        line("SIGNALS" if index == 0 else "", text)
    if not codes:
        line("SIGNALS", "none", "#7b879a")
    line("", Text("Unconfirmed: this row is an observation, not proof of a block or an exploit.", style="#7b879a"))
    return Panel(grid, border_style=EMBER, title=f"ROW {row_id} EXPLAINED", title_align="left", padding=(1, 2))


def report(console, rows, csv_path=None, elapsed=None, changes=None, table="all", checks=None, quiet=False):
    console.print(Text("  " + headline(rows), style="bold #e4e9f0"))
    console.print()
    if quiet:
        if changes is not None:
            console.print(changes_panel(changes))
        if checks is not None:
            console.print(expectations_panel(checks))
        console.print("[dim]  --quiet: panels and evidence rows are not printed; the exports have every row.[/]")
        if csv_path:
            Path(csv_path).write_text(csv_text(rows), encoding="utf-8", newline="")
            console.print("[dim]CSV saved:[/]", Text(str(csv_path)))
        return
    automatic = table == "auto"
    if automatic:
        table = "all" if len(rows) <= AUTO_TABLE_ROWS else "notable"
    probes = [row for row in rows if row.get("phase") != "baseline"]
    controls = [row for row in rows if row.get("phase") == "baseline"]
    width = console.width

    console.print(summary_cards(probes, controls, elapsed))
    if width >= 100:
        columns = Table.grid(expand=True, padding=(0, 1))
        columns.add_column(ratio=3)
        columns.add_column(ratio=2)
        columns.add_row(distribution_panel(probes, width), Group(latency_panel(probes), signals_panel(rows)))
        console.print(columns)
    else:
        console.print(distribution_panel(probes, width))
        console.print(latency_panel(probes))
        console.print(signals_panel(rows))
    if probes:
        console.print(matrix_panel(probes))
    differing = deliveries_panel(rows)
    if differing is not None:
        console.print(differing)
    grouped = groups_panel(rows)
    if grouped is not None:
        console.print(grouped)
    shown = rows if table == "all" else [row for row in rows if is_notable(row)] if table == "notable" else []
    if shown:
        console.print(evidence_table(shown, width))
        console.print(legend_line())
    if len(shown) < len(rows):
        hidden = len(rows) - len(shown)
        why = "unremarkable rows hidden" if table == "notable" else "rows hidden"
        note = f" (automatic above {AUTO_TABLE_ROWS} rows; use --table all)" if automatic else ""
        console.print(f"[dim]  {hidden} {why} by --table {table}{note}; the CSV has every row.[/]")
    if changes is not None:
        console.print(changes_panel(changes))
    if checks is not None:
        console.print(expectations_panel(checks))
    console.print(boundary_panel())
    if csv_path:
        Path(csv_path).write_text(csv_text(rows), encoding="utf-8", newline="")
        console.print("[dim]CSV saved:[/]", Text(str(csv_path)))


# ---------------------------------------------------------------------------
# live dashboard (interactive terminals only)
# ---------------------------------------------------------------------------
class LiveDashboard:
    """A transient, full-screen observation dashboard driven by scan callbacks."""

    def __init__(self, console, config, total):
        self.console = console
        self.config = config
        self.counts = Counter()
        self.feed = deque(maxlen=12)
        self.signals = Counter()
        self.latency = deque(maxlen=SPARK_WIDTH)
        self.differing = self.compared = 0
        self.requests = 0
        self.progress = Progress(
            SpinnerColumn(style=EMBER),
            TextColumn("[bold]Observing[/]"),
            BarColumn(complete_style=EMBER, finished_style=EMBER),
            TaskProgressColumn(),
            TextColumn("{task.completed:.0f}/{task.total:.0f}"),
            TimeElapsedColumn(),
            console=console,
        )
        self.task = self.progress.add_task("requests", total=total)
        self.layout = self._build_layout()

    def _build_layout(self):
        layout = Layout()
        layout.split_column(
            Layout(name="header", size=9),
            Layout(name="body"),
            Layout(name="progress", size=3),
        )
        layout["body"].split_row(Layout(name="side", ratio=2), Layout(name="feed", ratio=3))
        layout["side"].split_column(Layout(name="counters", size=len(COLORS) + 4), Layout(name="signals"))
        return layout

    def _counters_panel(self):
        grid = Table.grid(expand=True, padding=(0, 1))
        grid.add_column(no_wrap=True)
        grid.add_column(justify="right", no_wrap=True)
        for key in COLORS:
            grid.add_row(
                Text(f"{GLYPHS[key]} {key}", style=COLORS[key]),
                Text(str(self.counts.get(key, 0)), style="bold #e4e9f0"),
            )
        return Panel(grid, border_style=SURFACE, title="OBSERVATIONS", title_align="left", padding=(1, 2))

    def _signals_panel(self):
        grid = Table.grid(expand=True, padding=(0, 1))
        grid.add_column(no_wrap=True, overflow="ellipsis", ratio=1)
        grid.add_column(justify="right", no_wrap=True)
        grid.add_row(
            Text("differs from control", style="#c6cedb"),
            Text(f"{self.differing}/{self.compared}", style="bold #e4e9f0"),
        )
        if self.latency:
            # First, so a short terminal that clips the panel still shows it.
            grid.add_row(Text(_sparkline(list(self.latency)), style=EMBER), Text(f"{self.latency[-1]:g}ms", style="#7b879a"))
        for code, count in self.signals.most_common(6):
            grid.add_row(Text(f"● {signal_label(code)}", style=_signal_style(code)), Text(str(count), style="#c6cedb"))
        return Panel(grid, border_style=SURFACE, title="SIGNALS · LATENCY", title_align="left", padding=(1, 2))

    def _feed_panel(self):
        table = Table.grid(expand=True, padding=(0, 1))
        table.add_column(no_wrap=True)
        table.add_column(no_wrap=True)
        table.add_column(ratio=1)
        table.add_column(no_wrap=True)
        for row in self.feed:
            result = row.get("result") or "skipped"
            table.add_row(
                _status_cell(row.get("status")),
                Text(f"{GLYPHS.get(result, '·')}", style=COLORS.get(result, "#7b879a")),
                Text(
                    ("· " if row.get("phase") == "baseline" else "") + str(row.get("name") or "—"),
                    style="#aeb7c6",
                    overflow="ellipsis",
                ),
                Text(str(row.get("method") or ""), style="#6b7688"),
            )
        return Panel(table, border_style=SURFACE, title="LIVE FEED", title_align="left", padding=(1, 2))

    def _render(self):
        self.layout["header"].update(banner_panel(self.console.width))
        self.layout["counters"].update(self._counters_panel())
        self.layout["signals"].update(self._signals_panel())
        self.layout["feed"].update(self._feed_panel())
        self.layout["progress"].update(
            Panel(self.progress, border_style=SURFACE, padding=(0, 2))
        )
        return self.layout

    def update(self, row, requests):
        self.requests = requests
        if row.get("result"):
            self.counts[row["result"]] += 1
        self.feed.append(row)
        if row.get("phase") != "baseline":
            self.signals.update(code for code in (row.get("signals") or "").split(";") if code)
            if row.get("comparison") in {"same_sample", "different_sample"}:
                self.compared += 1
                self.differing += row["comparison"] == "different_sample"
            if isinstance(row.get("elapsed_ms"), (int, float)):
                self.latency.append(row["elapsed_ms"])
        # Repeats are sent before their row is reported, so the count can jump.
        self.progress.update(self.task, completed=requests)


def _run_with_dashboard(console, config, corpus, total):
    dashboard = LiveDashboard(console, config, total)
    with Live(dashboard._render(), console=console, screen=True, refresh_per_second=15, transient=True) as live:
        def update(row, requests):
            dashboard.update(row, requests)
            live.update(dashboard._render())

        return run_scan(config, corpus, on_row=update)


def _run_with_progress(console, config, corpus, total):
    with Progress(
        SpinnerColumn(style=EMBER),
        TextColumn("[bold]Observing[/]"),
        BarColumn(complete_style=EMBER),
        TaskProgressColumn(),
        TextColumn("{task.completed:.0f}/{task.total:.0f} requests"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
        disable=not console.is_terminal,
    ) as progress:
        task = progress.add_task("requests", total=total)
        return run_scan(config, corpus, on_row=lambda row, requests: progress.update(task, completed=requests))


def print_trend(console, trend, limit=40):
    """Several saved runs side by side. Nothing is sent."""
    runs = trend["runs"]
    table = Table(box=box.SIMPLE_HEAD, expand=True, header_style="bold #93a2b7")
    table.add_column("RUN", justify="right", no_wrap=True, style="bold " + EMBER)
    table.add_column("FILE", ratio=1, no_wrap=True, overflow="ellipsis")
    table.add_column("PROBES", justify="right", no_wrap=True)
    table.add_column("OBSERVATIONS", no_wrap=True)
    table.add_column("NOTABLE", justify="right", no_wrap=True)
    for index, run in enumerate(runs, 1):
        tally = Text()
        for result in COLORS:
            if run["results"].get(result):
                tally.append(f"{GLYPHS[result]}{run['results'][result]} ", style=COLORS[result])
        table.add_row(str(index), Text(run["label"]), str(run["probe_rows"]), tally, str(run["notable"]))
    print_banner(console)
    console.print(
        Text(
            f"  TREND   ·   {len(runs)} saved runs   ·   deliveries that changed: {len(trend['flips'])}   ·   "
            f"stayed the same: {trend['stable']}   ·   nothing sent",
            style="bold #f7b955",
        )
    )
    console.print(table)
    flips = Table(box=None, expand=True, padding=(0, 2), header_style="bold #93a2b7")
    flips.add_column("PROBE", no_wrap=True, overflow="ellipsis", ratio=1)
    flips.add_column("DELIVERY", no_wrap=True)
    for index in range(1, len(runs) + 1):
        flips.add_column(str(index), no_wrap=True, justify="center")
    for item in trend["flips"][:limit]:
        cells, before = [], None
        for position, state in enumerate(item["states"]):
            if state is None:
                cell = Text("–", style="#55606f")
            else:
                cell = Text(f"{GLYPHS.get(state[1], '?')}{state[0]}", style=COLORS.get(state[1], "#7b879a"))
                if position and state != before:
                    cell.stylize("bold underline")
            cells.append(cell)
            before = state
        flips.add_row(Text(str(item["name"] or "—")), Text(str(item["method"] or "—"), style="#aeb7c6"), *cells)
    body = [flips] if trend["flips"] else [Text("Every delivery kept its status and result in every run.")]
    if len(trend["flips"]) > limit:
        body.append(Text(f"… {len(trend['flips']) - limit} more in the JSON export", style="#7b879a"))
    console.print(
        Panel(
            Group(*body),
            border_style=EMBER if trend["flips"] else SURFACE,
            title="DELIVERIES THAT CHANGED BETWEEN RUNS  (cause not inferred)",
            title_align="left",
            padding=(1, 2),
        )
    )
    console.print(legend_line())
    console.print(boundary_panel())


def print_getting_started(console):
    """Shown when the command is run with no arguments. Sends nothing."""
    steps = Table.grid(padding=(0, 2))
    steps.add_column(no_wrap=True, style="bold " + EMBER)
    steps.add_column()
    for command, meaning in (
        ("firestorm --demo", "Try it now against the built-in loopback fixture"),
        ("firestorm --list-packs", "See the probe packs and how many requests each sends"),
        ("firestorm --explain-signals", "What every signal in the report means"),
        ("firestorm --url URL --dry-run", "Preview the exact requests for your lab; nothing is sent"),
        ("firestorm --url URL", "Run the default pack against an authorized lab endpoint"),
        ("firestorm --url URL --html report.html", "Also write a self-contained HTML report to share"),
        ("firestorm --url URL --expect FILE.json", "Check the run against expectations you wrote down"),
        ("firestorm --from-csv RUN.csv --compare OLD.csv", "Compare two saved runs; nothing is sent"),
        ("firestorm --from-csv RUN.csv --explain 7", "Describe one row of a saved run in words"),
        ("firestorm --trend A.csv B.csv C.csv", "See which deliveries changed across saved runs"),
        ("firestorm --help", "Every option"),
    ):
        steps.add_row(command, Text(meaning, style="#aeb7c6"))
    print_banner(console)
    console.print(Panel(steps, border_style=SURFACE, title="GETTING STARTED", title_align="left", padding=(1, 2)))
    console.print(
        "[dim]Default scope is a literal loopback address. Use only labs you own or are authorized "
        "to test.\nFrom a checkout, `python main.py` is the same command.[/]"
    )


def print_packs(console, packs, aliases):
    """Offline overview of the shipped packs. No request is sent."""
    table = Table(box=box.SIMPLE_HEAD, expand=True, header_style="bold #93a2b7")
    table.add_column("PACK", no_wrap=True, style="bold " + EMBER)
    table.add_column("INPUTS", justify="right", no_wrap=True)
    table.add_column("REQUESTS", justify="right", no_wrap=True)
    table.add_column("WHAT IT OBSERVES", ratio=1)
    for name, pack in packs.items():
        corpus = {name: pack["probes"]}
        table.add_row(
            Text(name), str(len(pack["probes"])), str(planned_requests(corpus)), Text(pack.get("description", ""))
        )
    table.add_section()
    for name, (corpus, note) in aliases.items():
        table.add_row(
            name,
            str(sum(len(values) for values in corpus.values())),
            str(planned_requests(corpus)),
            Text(note, style="#aeb7c6"),
        )
    print_banner(console)
    console.print(table)
    console.print("[dim]REQUESTS counts probe deliveries plus one neutral control per delivery profile.[/]")


def describe_pack(console, name, corpus):
    """Offline listing of every input in a pack: delivery, goal and side effects."""
    table = Table(box=box.SIMPLE_HEAD, expand=True, header_style="bold #93a2b7")
    table.add_column("INPUT", overflow="fold")
    table.add_column("DELIVERY", no_wrap=True)
    table.add_column("GOAL", ratio=4)
    table.add_column("POSSIBLE SIDE EFFECTS", ratio=3)
    for category, payloads in corpus.items():
        table.add_section()
        for payload in payloads:
            methods = [method for method, _ in deliveries(category, payload)] or ["skipped"]
            table.add_row(
                Text(str(payload.get("name", "—"))),
                Text("\n".join(methods), style="#aeb7c6"),
                Text(str(payload.get("goal", "—"))),
                Text(str(payload.get("side_effects", "not reviewed")), style="#d1a35f"),
            )
    print_banner(console)
    console.print(Text(f"Pack: {name}", style="bold"), Text(f"  {planned_requests(corpus)} requests with controls"))
    console.print(table)


def print_plan(console, config, corpus):
    """Dry run: the exact request order, and where the budget would cut it."""
    steps = schedule(
        corpus, config.baseline, config.control_samples, config.only_deliveries, config.repeat
    )
    table = Table(box=box.SIMPLE_HEAD, expand=True, header_style="bold #93a2b7")
    table.add_column("#", justify="right", no_wrap=True, style="#55606f")
    table.add_column("PHASE", no_wrap=True)
    table.add_column("CATEGORY", no_wrap=True, overflow="ellipsis")
    table.add_column("INPUT", ratio=1, overflow="fold")
    table.add_column("DELIVERY", no_wrap=True)
    table.add_column("BUDGET", no_wrap=True)
    for index, step in enumerate(steps, 1):
        inside = index <= config.max_requests
        control = step["phase"] == "baseline"
        table.add_row(
            str(index),
            Text(
                "control" if control else "probe" if step["attempt"] == 1 else f"repeat {step['attempt']}",
                style="#8aa0bd" if control else "#e4e9f0" if step["attempt"] == 1 else "#7b879a",
            ),
            Text("—" if control else str(step["category"]), style="#aeb7c6"),
            Text("neutral control" if control else str(step["name"]), style="#8aa0bd" if control else ""),
            Text(step["method"], style="#aeb7c6"),
            Text("sent", style="#6fd3c3") if inside else Text("⊘ over budget", style=COLORS["skipped"]),
        )
    print_banner(console)
    console.print("[bold]Endpoint[/]", Text(config.url))
    sent = min(len(steps), config.max_requests)
    seconds = max(0, sent - 1) * config.interval
    console.print(
        Text(
            f"  DRY RUN   ·   {sent} of {len(steps)} planned requests fit the budget of "
            f"{config.max_requests}   ·   at least {seconds:.1f}s of pacing",
            style="bold #f7b955",
        )
    )
    console.print(table)
    console.print("[dim]No request was sent. A 429 or Ctrl+C would stop a real run earlier.[/]")
    return steps


@dataclass
class ReportOptions:
    """Where a finished run goes: the terminal view and every optional export."""

    csv_path: object = None
    plain: bool = False
    screenshot: object = None
    previous: object = None
    json_path: object = None
    table: str = "all"
    markdown_path: object = None
    html_path: object = None
    expectations: object = None
    junit_path: object = None
    quiet: bool = False
    explain: object = None
    snapshot_path: object = None

    def console(self):
        # Record only when a rendering was asked for; dashboard frames are never recorded.
        return Console(record=bool(self.screenshot), color_system=None if self.plain else "auto", highlight=False)


def run_terminal(config, corpus, options=None):
    options = options or ReportOptions()
    screenshot, plain = options.screenshot, options.plain
    console = options.console()
    total = min(
        config.max_requests,
        planned_requests(
            corpus, config.baseline, config.control_samples, config.only_deliveries, config.repeat
        ),
    )
    # A full-screen Live dashboard only when we have a real terminal and are not
    # capturing an SVG (the recorded report must stay the shareable artifact).
    use_dashboard = console.is_terminal and not screenshot and not plain
    if use_dashboard:
        outcome = _run_with_dashboard(console, config, corpus, total)
    else:
        outcome = _run_with_progress(console, config, corpus, total)

    print_banner(console)
    console.print("[bold]Endpoint[/]", Text(config.url))
    console.print(
        f"[dim]Budget {config.max_requests} · Interval {config.interval}s · "
        f"Timeout {config.timeout}s · Redirects off · Controls share the budget[/]"
    )
    reason = outcome["stop_reason"].replace("_", " ").upper()
    console.print(
        Text(
            f"  {reason}   ·   {outcome['requests']} requests   ·   {outcome['elapsed_seconds']:.2f}s",
            style="bold #f7b955",
        )
    )
    if outcome["stop_reason"] != "completed":
        console.print("[dim]Selected inputs or deliveries may remain untested.[/]")
    console.print()
    return _finish(console, config, outcome, options)


def render_saved(rows, source, options=None, ruleset=None):
    """Render a saved results CSV again. Nothing is sent."""
    options = options or ReportOptions()
    console = options.console()
    config = ScanConfig(f"not recorded (rendered from {Path(source).name})", rules=ruleset)
    outcome = {
        "rows": rows,
        "stop_reason": "rendered_from_csv",
        "requests": 0,
        "planned": 0,
        "elapsed_seconds": None,
        "offline": True,
    }
    print_banner(console)
    console.print("[bold]Source[/]", Text(str(source)))
    console.print(Text(f"  SAVED RESULTS   ·   {len(rows)} rows   ·   nothing sent", style="bold #f7b955"))
    console.print()
    return _finish(console, config, outcome, options)


def _finish(console, config, outcome, options):
    previous, expectations, screenshot = options.previous, options.expectations, options.screenshot
    csv_path, table, quiet, explain = options.csv_path, options.table, options.quiet, options.explain
    json_path, markdown_path = options.json_path, options.markdown_path
    html_path, junit_path = options.html_path, options.junit_path
    changes = diff_runs(previous, outcome["rows"]) if previous is not None else None
    outcome["changes"] = changes
    # Before the report: the CSV it writes carries the expectation column.
    outcome["expectations"] = checks = evaluate(expectations, outcome["rows"]) if expectations else None
    report(
        console,
        outcome["rows"],
        csv_path,
        elapsed=outcome["elapsed_seconds"],
        changes=changes,
        table=table,
        checks=checks,
        quiet=quiet,
    )
    if html_path:
        Path(html_path).write_text(html_report(config, outcome, changes, config.rules), encoding="utf-8")
        console.print("[dim]HTML report saved:[/]", Text(str(html_path)))
    if markdown_path:
        Path(markdown_path).write_text(markdown_report(config, outcome, changes), encoding="utf-8")
        console.print("[dim]Markdown saved:[/]", Text(str(markdown_path)))
    if json_path:
        Path(json_path).write_text(json_report(config, outcome, changes), encoding="utf-8")
        console.print("[dim]JSON saved:[/]", Text(str(json_path)))
    if options.snapshot_path:
        entries, left_out = snapshot(outcome["rows"])
        skipped = f"; {left_out} rows without a repeatable response left out" if left_out else ""
        if not entries:
            console.print(f"[dim]--write-expectations: no row has a response to write down{skipped}.[/]")
        elif len(entries) > MAX_EXPECTATIONS:
            console.print(
                f"[dim]--write-expectations: {len(entries)} entries exceed the limit of {MAX_EXPECTATIONS}; "
                "narrow the run with --category or --probe. Nothing written.[/]"
            )
        else:
            Path(options.snapshot_path).write_text(snapshot_json(entries), encoding="utf-8")
            console.print(
                f"[dim]Expectations written ({len(entries)} entries{skipped}; review before relying on them):[/]",
                Text(str(options.snapshot_path)),
            )
    for row_id in explain or ():
        panel = explain_panel(outcome["rows"], row_id, config.rules, outcome.get("offline"))
        if panel is None:
            console.print(f"[dim]--explain {row_id}: no row with that number (1-{len(outcome['rows'])}).[/]")
        else:
            console.print(panel)
    if junit_path:
        Path(junit_path).write_text(junit_report(config, outcome, changes), encoding="utf-8")
        console.print("[dim]JUnit XML saved:[/]", Text(str(junit_path)))
    if screenshot:
        if str(screenshot).lower().endswith((".html", ".htm")):
            console.save_html(screenshot, inline_styles=True)
        else:
            console.save_svg(screenshot, title="Firestorm · observation report")
    return outcome
