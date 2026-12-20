"""Record the documented terminal runs against a loopback-only fixture."""

import csv
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from tests.fixture import fixture


def capture(url, pack, name, svg, expected_code, expected_rows):
    csv_path = Path(f"examples/{name}-results.csv")
    csv_path.unlink(missing_ok=True)
    args = [
        sys.executable,
        "main.py",
        "--url",
        url,
        "--pack",
        pack,
        "--block-status",
        "418",
        "--interval",
        "0.05",
        "--csv",
        str(csv_path),
        "--save-terminal",
        f"docs/images/{svg}.svg",
    ]
    run = subprocess.run(
        args, capture_output=True, text=True, check=False, timeout=30, env={**os.environ, "COLUMNS": "132"}
    )
    transcript = (
        "$ python main.py "
        + " ".join(args[2:])
        + "\n"
        + run.stdout
        + f"\nProcess exit code: {run.returncode} (expected {expected_code})\n"
    )
    path = "examples/demo.txt" if name == "demo" else f"examples/{name}-demo.txt"
    Path(path).write_text(transcript, encoding="utf-8")
    print(transcript, end="")
    if run.stderr:
        print(run.stderr, file=sys.stderr)
    if run.stderr or run.returncode != expected_code:
        return False
    with csv_path.open(encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    return len(rows) == expected_rows and (pack != "demo" or rows[-1]["result"] == "rate_limited")


def capture_compare(url):
    """Second demo run without the configured status, compared with the first."""
    args = [sys.executable, "main.py", "--url", url, "--pack", "demo", "--interval", "0.05", "--no-csv"]
    args += ["--compare", "examples/demo-results.csv", "--save-terminal", "docs/images/compare.svg"]
    args += ["--markdown", "examples/compare-report.md", "--html", "examples/compare-report.html"]
    run = subprocess.run(
        args, capture_output=True, text=True, check=False, timeout=30, env={**os.environ, "COLUMNS": "132"}
    )
    transcript = "$ python main.py " + " ".join(args[2:]) + "\n" + run.stdout
    transcript += f"\nProcess exit code: {run.returncode} (expected 1)\n"
    Path("examples/compare-demo.txt").write_text(transcript, encoding="utf-8")
    print(transcript, end="")
    return not run.stderr and run.returncode == 1 and "changed 3" in run.stdout


def record(args, name, expected_code, must_contain):
    """Run one documented command, keep its transcript, and check the outcome."""
    run = subprocess.run(
        args, capture_output=True, text=True, check=False, timeout=30, env={**os.environ, "COLUMNS": "132"}
    )
    shown = " ".join(Path(arg).name if arg.startswith(tempfile.gettempdir()) else arg for arg in args[2:])
    transcript = f"$ python main.py {shown}\n{run.stdout}"
    transcript += f"\nProcess exit code: {run.returncode} (expected {expected_code})\n"
    Path(f"examples/{name}-demo.txt").write_text(transcript, encoding="utf-8")
    print(transcript, end="")
    return not run.stderr and run.returncode == expected_code and must_contain in run.stdout


def capture_expectations(url):
    """The demo without its configured status, checked against the shipped expectations."""
    args = [sys.executable, "main.py", "--url", url, "--pack", "demo", "--interval", "0.05", "--no-csv"]
    args += ["--quiet", "--expect", "examples/expectations.example.json"]
    args += ["--save-terminal", "docs/images/expect.svg"]
    return record(args, "expect", 1, "unmet 3")


def capture_trend(url, directory):
    """Three real runs lined up: with, without and again with the configured status."""
    paths = ["examples/demo-results.csv"]
    for name, status in (("run-2.csv", "499"), ("run-3.csv", "418")):
        paths.append(str(Path(directory) / name))
        args = [sys.executable, "main.py", "--url", url, "--pack", "demo", "--interval", "0.05"]
        args += ["--block-status", status, "--csv", paths[-1], "--quiet", "--plain"]
        subprocess.run(args, capture_output=True, check=False, timeout=30)
    args = [sys.executable, "main.py", "--trend", *paths, "--save-terminal", "docs/images/trend.svg"]
    return record(args, "trend", 0, "deliveries that changed: 3")


def capture_deliveries(url, directory):
    """A path that answers GET and POST differently, written down as expectations."""
    args = [sys.executable, "main.py", "--url", url + "mixed", "--pack", "reflection", "--interval", "0.05"]
    args += ["--no-csv", "--table", "none", "--write-expectations", "examples/deliveries-expectations.json"]
    args += ["--save-terminal", "docs/images/deliveries.svg"]
    return record(args, "deliveries", 0, "DIFFERENT OUTCOME BY DELIVERY  /  2 inputs")


def main():
    with fixture() as (_, url), tempfile.TemporaryDirectory() as directory:
        demo = capture(url, "demo", "demo", "terminal", 1, 25)
        boundary = capture(url + "boundary", "boundaries", "boundaries", "boundaries", 0, 12)
        research = capture(url + "research", "research", "research", "research", 0, 26)
        compared = capture_compare(url)
        expected = capture_expectations(url)
        trend = capture_trend(url, directory)
        deliveries = capture_deliveries(url, directory)
    return 0 if demo and boundary and research and compared and expected and trend and deliveries else 1


if __name__ == "__main__":
    sys.exit(main())
