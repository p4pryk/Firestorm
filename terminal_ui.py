"""Firestorm console: gradient branding, a live observation dashboard and a
rich evidence report. Every rendered value is an observation, never a verdict."""

import statistics
from collections import Counter, deque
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

from engine import VERSION
from rules import SIGNAL_LABELS
from runner import csv_text, planned_requests, run_scan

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
    "latency_outlier": "#f29e4c",
    "auth_challenge": "#d1a35f",
    "retry_after": "#d1a35f",
    "vendor_string": "#7b879a",
    "redirect": "#a69af8",
    "rate_limit": "#f26d5b",
    "server_error": "#f26d5b",
    "oversized_body": "#7b879a",
}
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


def _sparkline(values):
    if not values:
        return ""
    low, high = min(values), max(values)
    span = (high - low) or 1
    return "".join(BLOCKS[1 + int((value - low) / span * (len(BLOCKS) - 2))] for value in values)


def _signal_badges(signals):
    text = Text()
    for code in [part for part in (signals or "").split(";") if part]:
        if len(text):
            text.append(" ")
        text.append(f"{SIGNAL_LABELS.get(code, code)}", style=SIGNAL_STYLE.get(code, "#7b879a"))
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
        title="LATENCY  /  PER-PROBE SPARKLINE",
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
            Text(f"● {SIGNAL_LABELS.get(code, code)}", style=SIGNAL_STYLE.get(code, "#7b879a")),
            Text(str(count), style="#c6cedb"),
        )
    return Panel(
        grid,
        border_style=SURFACE,
        title="SIGNALS OBSERVED  (unconfirmed)",
        title_align="left",
        padding=(1, 2),
    )


def evidence_table(rows, width):
    compact = width < 100
    table = Table(box=box.SIMPLE_HEAD, expand=True, padding=(0, 1), header_style="bold #93a2b7")
    table.add_column("#", justify="right", no_wrap=True, style="#55606f")
    table.add_column("PROBE" if compact else "PHASE / PROBE", no_wrap=True, overflow="ellipsis", ratio=1)
    table.add_column("DELIVERY", no_wrap=True)
    table.add_column("HTTP", no_wrap=True)
    table.add_column("OBSERVATION", no_wrap=True)
    table.add_column("BASELINE", no_wrap=True)
    if not compact:
        table.add_column("SIGNALS")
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
        if similarity is not None:
            comparison = f"{comparison}  {similarity * 100:.0f}%"
        cells = [
            str(row.get("id") or ""),
            label,
            Text(str(row.get("method") or "—")),
            _status_cell(row.get("status")),
            observation,
            Text(comparison, style="#aeb7c6"),
        ]
        if not compact:
            cells.append(_signal_badges(row.get("signals")))
        table.add_row(*cells)
    return table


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


def report(console, rows, csv_path=None, elapsed=None):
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
    console.print(evidence_table(rows, width))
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
        layout["body"].split_row(Layout(name="counters", ratio=2), Layout(name="feed", ratio=3))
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


def run_terminal(config, corpus, csv_path=None, plain=False, screenshot=None):
    console = Console(record=True, color_system=None if plain else "auto", highlight=False)
    total = min(config.max_requests, planned_requests(corpus, config.baseline))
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
    report(console, outcome["rows"], csv_path, elapsed=outcome["elapsed_seconds"])
    if screenshot:
        console.save_svg(screenshot, title="Firestorm · actual local fixture run")
    return outcome
