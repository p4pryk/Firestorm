"""Firestorm console interface for bounded HTTP response observations."""

import argparse
import fnmatch
import json
import math
import os
import sys
from pathlib import Path

from rich.console import Console
from rich.text import Text

# Preserve the small public helpers used by scripts and regression tests.
from .engine import BODY_LIMIT as BODY_LIMIT
from .engine import DELIVERY_NAMES, VERSION
from .engine import FIELDS as FIELDS
from .engine import RESULTS as RESULTS
from .engine import ProbeClient as ProbeClient
from .engine import detect_blocked as detect_blocked
from .engine import send_payload as send_payload
from .engine import validate_target as validate_target
from .expectations import has_unmet, load_expectations
from .fixture import fixture
from .history import has_changes, load_previous, load_results
from .packs import PACKS, load_pack
from .payload_io import _audit_payloads, _load_extra_payloads_file, _merge_extra_payloads
from .payloads import PAYLOADS
from .rules import load_json, load_ruleset
from .runner import ScanConfig
from .terminal_ui import (
    ReportOptions,
    describe_pack,
    print_getting_started,
    print_packs,
    print_plan,
    print_signal_reference,
    print_trend,
    render_saved,
    report,
    run_terminal,
)
from .trend import MAX_RUNS, build_trend, run_labels, trend_json, trend_markdown


def print_report(results, csv_path=None):
    report(Console(), results, csv_path)


# Fixture path that answers each pack with its intended local scenario.
DEMO_PATHS = {
    "demo": "",
    "reflection": "marker",
    "normalization": "normalization",
    "boundaries": "boundary",
    "json_parsing": "json-parser",
    "xml_parsing": "xml-parser",
    "parameter_pollution": "parameters",
    "research": "research",
}

# A shared file must not widen the scope or pull in further files on its own.
PROFILE_FORBIDDEN = {"profile", "allow_remote", "help", "version", "trend", "completion"}


def profile_arguments(parser, argv):
    """Turn ``--profile FILE`` into leading arguments, so explicit options win."""
    finder = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    finder.add_argument("--profile")
    path = finder.parse_known_args(argv)[0].profile
    if not path:
        return []
    with open(path, encoding="utf-8") as handle:
        data = load_json(handle, "profile")
    if not isinstance(data, dict):
        raise ValueError("profile: expected a JSON object of option names")
    flags = {action.dest: action for action in parser._actions if action.option_strings}

    def given(*options):
        return any(item == option or item.startswith(option + "=") for item in argv for option in options)

    # A target or CSV path typed on the command line replaces the profile's choice.
    overridden = set()
    if given("--url", "--host"):
        overridden |= {"url", "host", "port"}
    if given("--csv"):
        overridden.add("no_csv")
    if given("--no-csv"):
        overridden.add("csv")
    extra = []
    for key, value in data.items():
        dest = str(key).lstrip("-").replace("-", "_")
        action = flags.get(dest)
        if action is None or dest in PROFILE_FORBIDDEN:
            raise ValueError(f"profile: option {key!r} is unknown or not allowed in a profile")
        option = action.option_strings[0]
        if action.nargs == 0:
            if not isinstance(value, bool):
                raise ValueError(f"profile: {key!r} must be true or false")
            extra += [option] if value and dest not in overridden else []
            continue
        values = value if isinstance(value, list) else [value]
        if isinstance(value, list) and not isinstance(action, argparse._AppendAction):
            values = [",".join(str(item) for item in value)]
        for item in values:
            if isinstance(item, (bool, dict, list)) or item is None:
                raise ValueError(f"profile: {key!r} has an unsupported value")
            if dest not in overridden:
                extra.append(f"{option}={item}")
    return extra


def completion_script(parser, shell):
    """A completion script for the long options, built from the parser itself."""
    actions = [action for action in parser._actions if action.option_strings and action.dest != "help"]
    options = [action.option_strings[0] for action in actions] + ["--help"]
    if shell == "fish":
        lines = []
        for action in actions:
            text = (action.help or "").replace("'", "").replace("%", "")
            line = f"complete -c firestorm -l {action.option_strings[0][2:]} -d '{text[:70]}'"
            if action.choices:
                line += " -x -a '" + " ".join(str(choice) for choice in action.choices) + "'"
            elif action.nargs != 0:
                line += " -r"
            lines.append(line)
        return "\n".join(lines) + "\n"
    choices = "\n".join(
        f"    {action.option_strings[0]}) COMPREPLY=($(compgen -W \"{' '.join(str(c) for c in action.choices)}\""
        ' -- "$cur")); return ;;'
        for action in actions
        if action.choices
    )
    script = f"""_firestorm() {{
  local cur prev
  cur="${{COMP_WORDS[COMP_CWORD]}}"
  prev="${{COMP_WORDS[COMP_CWORD-1]}}"
  case "$prev" in
{choices}
  esac
  if [[ "$cur" == -* ]]; then
    COMPREPLY=($(compgen -W "{' '.join(options)}" -- "$cur"))
  else
    COMPREPLY=($(compgen -f -- "$cur"))
  fi
}}
complete -o filenames -F _firestorm firestorm
"""
    if shell == "zsh":
        # Meant to be sourced after compinit: source <(firestorm --completion zsh)
        return "autoload -U +X bashcompinit && bashcompinit\n" + script
    return script


def _refuse_overwrite(parser, inputs, *outputs):
    """A report must not replace a file the same command reads."""
    sources = {os.path.realpath(path) for path in inputs}
    for path in outputs:
        if path and os.path.realpath(path) in sources:
            parser.error(f"{path} is read by this command; choose another output path")


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="firestorm",
        usage="firestorm (--url URL | --demo | --from-csv FILE | --trend CSV CSV ...) [options]",
        description="Firestorm: HTTP observations, not exploit validation",
        epilog="Exit codes: 0 no error recorded (not a security pass), 1 a 429, transport or server error, "
        "2 invalid input or output, 3 a change with --fail-on-change, 4 an unmet expectation, "
        "130 interrupted. Run with no arguments for a getting-started screen.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=f"firestorm {VERSION}")
    add = parser.add_argument_group("target").add_argument
    add("--url", help="Exact HTTP(S) lab endpoint (literal loopback by default)")
    add("--host", help="Legacy literal IP/hostname; prefer --url")
    add("--port", type=int, default=80, help="Port for --host; default 80")
    add("--allow-remote", action="store_true", help="Explicitly permit an authorized remote lab")
    add("--demo", action="store_true", help="Run a pack against the built-in loopback fixture; no target needed")

    add = parser.add_argument_group("what to send").add_argument
    add("--pack", default="core", choices=(*PACKS, "core", "research", "legacy"), help="Probe pack; default core")
    add("--category", action="append", help="Select a category; repeatable")
    add("--probe", action="append", help="Keep inputs whose name matches this glob; repeatable")
    add("--delivery", action="append", help="Keep only this delivery, e.g. GET+Query; repeatable")
    add("--payloads-only", help="Use only this JSON/CSV/TXT input file")
    add("--extra-payloads", action="append", default=[], help="Add inputs from this file; repeatable")
    add("--dry-run", action="store_true", help="Show the planned requests and send nothing")

    add = parser.add_argument_group("limits").add_argument
    add("--max-requests", type=int, default=100, help="Request budget, controls included; default 100")
    add("--max-time", type=float, help="Stop starting new requests after this many seconds; default no limit")
    add("--interval", type=float, default=0.2, help="Minimum seconds between request starts; default 0.2")
    add("--timeout", type=float, default=5, help="Seconds to wait for one response; default 5")

    add = parser.add_argument_group("controls and rules").add_argument
    add("--no-baseline", action="store_true", help="Disable neutral controls")
    add(
        "--control-samples",
        type=int,
        default=1,
        help="Send each neutral control 1-5 times to measure its own stability",
    )
    add(
        "--repeat",
        type=int,
        default=1,
        help="Send each probe delivery 1-5 times and record whether the responses agree",
    )
    add("--block-status", help="Comma-separated status signals; never confirms WAF action")
    add("--rules", help="JSON file with extra denial phrases and signal thresholds")

    add = parser.add_argument_group("checks").add_argument
    add("--expect", help="JSON file of expected observations per probe; exit 4 when one is unmet")
    add(
        "--write-expectations",
        metavar="FILE",
        help="Write this run's observations as an --expect file to review and keep",
    )
    add("--compare", help="Earlier Firestorm CSV; report what changed since that run")
    add("--fail-on-change", action="store_true", help="With --compare or --trend: exit 3 if anything changed")

    add = parser.add_argument_group("output").add_argument
    add(
        "--table",
        choices=("auto", "all", "notable", "none"),
        default="auto",
        help="Evidence rows to print; the CSV always has every row",
    )
    add("--quiet", action="store_true", help="Print the one-line summary and any checks, not the full report")
    add("--explain", action="append", type=int, metavar="ROW", help="Describe this row number in words; repeatable")
    add("--plain", action="store_true", help="Disable terminal colors")
    add("--csv", default="firestorm-results.csv", help="Results CSV path; default firestorm-results.csv")
    add("--no-csv", action="store_true", help="Do not write the results CSV")
    add("--json", help="Also write a machine-readable JSON report to this path")
    add("--markdown", help="Also write a Markdown summary to this path")
    add("--html", help="Also write a self-contained HTML report to this path")
    add("--junit", help="Also write JUnit XML for --expect and --compare checks to this path")
    add("--save-terminal", help="Save the terminal rendering as SVG, or HTML for .html")

    add = parser.add_argument_group("saved runs (nothing is sent)").add_argument
    add("--from-csv", help="Render a saved results CSV again (with --compare, --expect, --html ...)")
    add(
        "--trend",
        nargs="+",
        metavar="CSV",
        help="Line up 2-20 saved results CSVs, oldest first, and list deliveries that changed",
    )

    add = parser.add_argument_group("reference (nothing is sent)").add_argument
    add("--list-packs", action="store_true", help="Show the shipped packs and exit")
    add("--describe", action="store_true", help="Show every input of --pack and exit")
    add("--explain-signals", action="store_true", help="Show what each signal means (with --rules applied)")
    add("--audit-payloads", action="store_true", help="Print a JSON audit of the legacy corpus and exit")
    add("--completion", choices=("bash", "zsh", "fish"), help="Print a shell completion script and exit")
    add("--profile", help="JSON file of option defaults; command-line options win")
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        argv = profile_arguments(parser, argv) + argv
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    args = parser.parse_args(argv)
    if args.completion:
        print(completion_script(parser, args.completion), end="")
        raise SystemExit(0)
    if args.trend:
        allowed = {"trend", "json", "markdown", "save_terminal", "fail_on_change", "plain", "profile"}
        allowed |= {"help", "version"}
        others = [
            action.option_strings[0]
            for action in parser._actions
            if action.option_strings
            and action.dest not in allowed
            and getattr(args, action.dest, None) != parser.get_default(action.dest)
        ]
        if others:
            parser.error(
                "--trend only reads saved CSVs; it accepts --json, --markdown, --save-terminal, --fail-on-change and "
                "--plain, not " + ", ".join(others)
            )
        if not 2 <= len(args.trend) <= MAX_RUNS:
            parser.error(f"--trend needs between 2 and {MAX_RUNS} results CSVs after one --trend")
        _refuse_overwrite(parser, args.trend, args.json, args.markdown, args.save_terminal)
        return args
    if args.audit_payloads or args.list_packs or args.describe or args.explain_signals:
        return args
    if args.from_csv:
        sending = ("url", "host", "allow_remote", "demo", "dry_run", "payloads_only", "extra_payloads")
        if any(getattr(args, name) for name in sending):
            parser.error("--from-csv sends nothing; do not combine it with a target, inputs or --dry-run")
        # Options that shape a live run would be silently ignored here; say so instead.
        live = ("category", "probe", "delivery", "block_status", "no_baseline", "pack", "repeat")
        live += ("control_samples", "max_requests", "max_time", "timeout", "interval", "port")
        ignored = [name for name in live if getattr(args, name) != parser.get_default(name)]
        if ignored:
            names = ", ".join("--" + name.replace("_", "-") for name in ignored)
            parser.error(f"--from-csv renders the saved rows as they are; {names} applies only to a live run")
        if args.fail_on_change and not args.compare:
            parser.error("--fail-on-change needs --compare")
        if not any(item == "--csv" or item.startswith("--csv=") for item in argv):
            args.no_csv = True
        inputs = [path for path in (args.from_csv, args.compare, args.expect, args.rules) if path]
        _refuse_overwrite(
            parser, inputs, args.json, args.html, args.markdown, args.junit, args.save_terminal, args.write_expectations
        )
        return args
    if args.demo:
        if args.url or args.host or args.allow_remote:
            parser.error("--demo uses the built-in loopback fixture; do not pass a target")
        explicit = any(item == "--pack" or item.startswith("--pack=") for item in argv)
        args.pack = args.pack if explicit else "demo"
        if args.pack not in DEMO_PATHS:
            parser.error("--demo supports these packs: " + ", ".join(DEMO_PATHS))
        if not any(item == "--csv" or item.startswith("--csv=") for item in argv):
            args.no_csv = True
        if args.pack == "demo" and not args.block_status:
            args.block_status = "418"
        if not any(item == "--interval" or item.startswith("--interval=") for item in argv):
            args.interval = 0.05
        args.url = "http://127.0.0.1/"  # replaced by the fixture address at run time
    if args.write_expectations and args.dry_run:
        parser.error("--write-expectations needs a run or --from-csv; a dry run observes nothing")
    inputs = [args.expect, args.compare, args.rules, args.payloads_only, *args.extra_payloads]
    _refuse_overwrite(parser, [path for path in inputs if path], args.write_expectations)
    if args.url and args.host:
        parser.error("choose --url or --host")
    if not args.url and not args.host:
        parser.error("--url is required")
    if args.host:
        host = args.host
        if any(c in host for c in "/?#@"):
            parser.error("--host must be a bare host")
        if ":" in host and not host.startswith("["):
            host = "[" + host + "]"
        args.url = f"http://{host}:{args.port}/"
    try:
        validate_target(args.url, args.allow_remote)
        if (
            not math.isfinite(args.timeout)
            or not math.isfinite(args.interval)
            or args.timeout <= 0
            or args.interval < 0
            or args.max_requests <= 0
            or not 1 <= args.control_samples <= 5
            or not 1 <= args.repeat <= 5
            or (args.max_time is not None and not (math.isfinite(args.max_time) and args.max_time > 0))
        ):
            raise ValueError(
                "timeout/budget/max-time must be positive, interval nonnegative, control samples and repeat 1-5; "
                "values must be finite"
            )
        args.block_status = (
            {int(code) for code in args.block_status.split(",")} if args.block_status else set()
        )
        if any(code < 100 or code > 599 for code in args.block_status):
            raise ValueError("block statuses must be between 100 and 599")
        if args.fail_on_change and not args.compare:
            raise ValueError("--fail-on-change needs --compare")
        if args.delivery:
            known = {name.lower(): name for name in DELIVERY_NAMES}
            unknown = [name for name in args.delivery if name.lower() not in known]
            if unknown:
                raise ValueError("unknown delivery; choose from " + ", ".join(DELIVERY_NAMES))
            args.delivery = frozenset(known[name.lower()] for name in args.delivery)
    except ValueError as exc:
        parser.error(str(exc))
    return args


def main(argv=None):
    if (sys.argv[1:] if argv is None else list(argv)) == []:
        print_getting_started(Console(highlight=False))
        return 0
    args = parse_args(argv)
    if args.demo:
        with fixture() as (_, url):
            args.url = url + DEMO_PATHS[args.pack]
            code = run(args)
        if args.pack == "demo" and code == 1:
            print("The demo pack ends on HTTP 429 by design, so exit code 1 is expected.", file=sys.stderr)
        return code
    return run(args)


def run(args):
    if args.audit_payloads:
        print(json.dumps(_audit_payloads(PAYLOADS), indent=2))
        return 0
    if args.list_packs:
        aliases = {
            "core": (load_pack("core"), "Default: every reviewed pack except demo."),
            "research": (load_pack("research"), "The three parser-discrepancy packs together."),
            "legacy": (load_pack("legacy"), "Opt-in legacy corpus. Disposable labs only."),
        }
        print_packs(Console(color_system=None if args.plain else "auto", highlight=False), PACKS, aliases)
        return 0
    if args.explain_signals:
        console = Console(color_system=None if args.plain else "auto", highlight=False)
        try:
            print_signal_reference(console, load_ruleset(args.rules) if args.rules else None)
        except (OSError, ValueError) as exc:
            print(f"Input/output error: {exc}", file=sys.stderr)
            return 2
        return 0
    if args.describe:
        console = Console(color_system=None if args.plain else "auto", highlight=False)
        describe_pack(console, args.pack, load_pack(args.pack))
        return 0
    if args.trend:
        try:
            labels = run_labels(args.trend)
            trend = build_trend([(label, load_results(path)) for label, path in zip(labels, args.trend)])
            if args.json:
                Path(args.json).write_text(trend_json(trend), encoding="utf-8")
            if args.markdown:
                Path(args.markdown).write_text(trend_markdown(trend), encoding="utf-8")
        except (OSError, ValueError) as exc:
            print(f"Input/output error: {exc}", file=sys.stderr)
            return 2
        console = Console(
            record=bool(args.save_terminal), color_system=None if args.plain else "auto", highlight=False
        )
        print_trend(console, trend)
        if args.json:
            console.print("[dim]JSON saved:[/]", Text(str(args.json)))
        if args.markdown:
            console.print("[dim]Markdown saved:[/]", Text(str(args.markdown)))
        try:
            if args.save_terminal and args.save_terminal.lower().endswith((".html", ".htm")):
                console.save_html(args.save_terminal, inline_styles=True)
            elif args.save_terminal:
                console.save_svg(args.save_terminal, title="Firestorm · trend across saved runs")
        except OSError as exc:
            print(f"Input/output error: {exc}", file=sys.stderr)
            return 2
        return 3 if args.fail_on_change and trend["flips"] else 0
    if args.from_csv:
        try:
            rows = load_results(args.from_csv)
            previous = load_previous(args.compare) if args.compare else None
            options = _report_options(args, previous, load_expectations(args.expect) if args.expect else None)
            ruleset = load_ruleset(args.rules) if args.rules else None
            outcome = render_saved(rows, args.from_csv, options, ruleset)
        except (OSError, ValueError) as exc:
            print(f"Input/output error: {exc}", file=sys.stderr)
            return 2
        return _checks_code(args, outcome)
    try:
        notes = []
        if args.payloads_only:
            stats = {}
            corpus = _load_extra_payloads_file(args.payloads_only, stats)
            if stats["ignored"]:
                notes.append(f"{stats['ignored']} unusable rows ignored in {args.payloads_only}")
        else:
            corpus = load_pack(args.pack)
        for path in args.extra_payloads:
            stats = {}
            corpus, merged = _merge_extra_payloads(corpus, _load_extra_payloads_file(path, stats))
            dropped = merged["extra_total"] - merged["added"]
            if stats["ignored"] or dropped:
                notes.append(
                    f"{path}: {merged['added']} inputs added, {dropped} dropped as duplicate or "
                    f"near-duplicate, {stats['ignored']} unusable rows ignored"
                )
        for note in notes:
            print(f"Note: {note}", file=sys.stderr)
        if args.category:
            if set(args.category) - corpus.keys():
                raise ValueError("unknown category")
            corpus = {cat: values for cat, values in corpus.items() if cat in args.category}
        if args.probe:
            corpus = {
                cat: [
                    item
                    for item in values
                    if any(fnmatch.fnmatchcase(str(item.get("name", "")), glob) for glob in args.probe)
                ]
                for cat, values in corpus.items()
            }
            corpus = {cat: values for cat, values in corpus.items() if values}
        if not any(corpus.values()):
            raise ValueError("no valid payloads selected")
        config = ScanConfig(
            args.url,
            args.timeout,
            args.interval,
            args.max_requests,
            args.block_status,
            baseline=not args.no_baseline,
            control_samples=args.control_samples,
            rules=load_ruleset(args.rules) if args.rules else None,
            only_deliveries=args.delivery,
            repeat=args.repeat,
            max_time=args.max_time,
        )
        # Read the earlier run first: --compare and --csv may name the same file. Both files
        # are read before a dry run too, so a plan that passes is a run that can start.
        previous = load_previous(args.compare) if args.compare else None
        expectations = load_expectations(args.expect) if args.expect else None
        if args.dry_run:
            console = Console(color_system=None if args.plain else "auto", highlight=False)
            if not print_plan(console, config, corpus):
                raise ValueError("no delivery matches the selection")
            return 0
        outcome = run_terminal(config, corpus, _report_options(args, previous, expectations))
    except KeyboardInterrupt:
        print("\nInterrupted while preparing terminal output.", file=sys.stderr)
        return 130
    except (OSError, ValueError) as exc:
        print(f"Input/output error: {exc}", file=sys.stderr)
        return 2
    if outcome["stop_reason"] == "cancelled":
        return 130
    if outcome["stop_reason"] == "rate_limited" or any(
        row["result"] in {"transport_error", "server_error"}
        or "attempt_error" in (row.get("signals") or "").split(";")
        for row in outcome["rows"]
    ):
        return 1
    return _checks_code(args, outcome)


def _report_options(args, previous, expectations):
    return ReportOptions(
        csv_path=None if args.no_csv else args.csv,
        plain=args.plain,
        screenshot=args.save_terminal,
        previous=previous,
        json_path=args.json,
        table=args.table,
        markdown_path=args.markdown,
        html_path=args.html,
        expectations=expectations,
        junit_path=args.junit,
        quiet=args.quiet,
        explain=args.explain,
        snapshot_path=args.write_expectations,
    )


def _checks_code(args, outcome):
    """Exit 4 for an unmet expectation, then 3 for a change, else 0."""
    if has_unmet(outcome.get("expectations")):
        return 4
    return 3 if args.fail_on_change and has_changes(outcome["changes"]) else 0


if __name__ == "__main__":
    sys.exit(main())
