# Changelog

## 3.11.0 — Unreleased

- Add `--write-expectations FILE`: write a finished or saved run as an `--expect` file —
  result and status per input, one entry per delivery only where deliveries were answered
  differently. Unanswered rows are left out and counted. The file says what one run
  observed and is meant to be reviewed.
- Reports list inputs that were not answered with the same status and result on every
  delivery ("same input, different outcome by delivery") in the terminal, HTML and
  Markdown reports and as `delivery_differences` in the JSON. The cause is not inferred.
- `--trend` accepts `--markdown PATH`.
- An expectations file may hold up to 1000 entries (was 200).

## 3.10.0

- Add `--expect FILE`: check a run (or a saved CSV) against expectations per probe —
  result, status, comparison, required and forbidden signals. Unmet expectations and rules
  that matched no row are listed in every report; exit code 4. CSV column `expectation`.
- Add `--repeat N`: send each probe delivery up to five times. CSV columns `attempts` and
  `attempts_agree`; a disagreement adds the `inconsistent` signal. Repeats share the budget.
- Add `--trend CSV CSV ...`: line up 2-20 saved runs and list the deliveries whose status or
  result changed, with their state in each run. Offline; `--json` and `--fail-on-change`.
- Add `--max-time SECONDS`: a wall-clock limit for the whole run (stop reason
  `time_limit_reached`).
- Every report starts with one plain sentence about the run (also `headline` in the JSON).
  `--quiet` prints only that sentence and any comparison or expectation checks.
- The evidence table shows repeat agreement and marks rows with an unmet expectation.
- Add `--explain ROW`: describe one row in words — why it got its result, what each of
  its signals means and which rows received the same response. Works live and offline.
- `--trend` accepts `--save-terminal`.
- The live dashboard shows signal counts, how many probes differ from their control and a
  latency sparkline.
- `--help` groups the options by purpose and lists the exit codes.
- Add `--completion bash|zsh|fish`: print a shell completion script built from the options.
- README gains a recipes table; `examples/ci-pipeline.example.yml` shows a pipeline gate.
- Add `--junit PATH`: JUnit XML with one case per expectation rule, one per changed
  delivery and one for the run itself, for pipelines that display test reports.
- HTML report: filter buttons (notable, all, per result, unmet expectations) that work
  without scripts, a per-probe latency chart, and repeat agreement next to the signals.
- Fixes from a second independent review: control characters in names and saved files are
  replaced, so they cannot carry terminal escape sequences; the coverage matrix is bounded
  for files with thousands of categories; a watched phrase no longer makes a row notable
  on its own; an offline HTML report no longer prints default thresholds as the run's;
  `--from-csv` rejects options that only shape a live run instead of ignoring them;
  saved numbers are range-checked; errors name the results file correctly; controls in
  CSVs without a `phase` column are recognized.
- Fixes from a third independent review: an error that only a repeated attempt met is
  recorded as `attempt_error` and exits 1; Ctrl+C during repeats keeps the completed
  observation; `budget_reached` and `time_limit_reached` are reported only when selected
  work was really left unsent; `--max-time` also holds across the pacing interval;
  expectations match formula-like names in saved CSVs, reject control characters,
  unknown signal codes and unencodable text before any request, and can expect a
  `skipped` row; deeply nested JSON files are an input error; JUnit marks cancelled runs
  as errors and truncated runs as skipped; `--trend` rejects options it would ignore;
  reports cannot overwrite a file the same command reads; `--dry-run` validates
  `--expect` and `--compare`.
- The built-in fixture gains a `flaky` path that denies every second identical request.

## 3.9.0 — Unreleased

- Add `--html PATH`: a self-contained HTML report with summary cards, observation
  distribution, signal meanings, coverage matrix, response groups, changes and every row.
  It has no scripts, loads nothing from the network and contains no response bodies.
- Add `--from-csv FILE`: render a saved results CSV again without sending anything. It
  works with `--compare`, `--fail-on-change`, `--html`, `--markdown`, `--json`, `--table`
  and `--save-terminal`, so two saved runs can be compared offline.
- Add signal `status_shift`: the HTTP status differs from a clean neutral control's. It is
  left out of `--compare`, which already compares the status, so older CSVs stay comparable.
- Rules files accept `watch_phrases`: named phrase lists that add a `watch_<name>` signal
  without changing any result.
- The JSON report gains `source` (`live_run` or `results_csv`).

## 3.8.0 — Unreleased

- Add response groups: rows with the same status and identical complete body sample share
  a `response_group` letter; the report lists the groups and the evidence table shows them.
- Add signals `cache_hit` (an `Age` header above zero) and, on rows without HTTP headers,
  `timeout`, `connection_reset`, `connection_failed` and `tls_error`.
- Report unusable and duplicate rows from `--payloads-only` and `--extra-payloads` on
  standard error instead of dropping them silently.
- Add CSV column `response_group`; the Markdown report shows it for notable rows.
- Add `--demo`: run a reviewed pack against a built-in loopback fixture, with no target
  and no file output. The fixture now ships as `firestorm.fixture`; `tests.fixture` remains.
- Running the command with no arguments prints a getting-started screen.
- Shorten two signal labels in the report (`reflected`, `divergence`) and scale the
  latency sparkline from zero, so near-equal timings no longer look like spikes.
- Behaviour change: an input that cannot be encoded as HTTP (for example a header value
  with a line break) is now `skipped` with no request sent and no budget used; it used to
  be recorded as `transport_error`, which stopped the run with exit code 1.
- Behaviour change: abbreviated options such as `--prof` are rejected.
- Fixes from an independent review: category and input names containing Rich markup no
  longer crash the report; oversized CSV fields are an input error instead of a
  traceback; a `Content-Type` header probe is compared with a neutral control; a run
  that ends exactly on its budget is `completed`; `--url`/`--host` and `--csv`/`--no-csv`
  on the command line replace the profile's choice; Markdown reports escape HTML, links
  and emphasis in names; tab-separated inputs may contain `|`; JSON `null` values are
  ignored and counted instead of being sent as "None"; files with a byte-order mark load;
  vendor hints need a whole word and no longer make a row notable on their own; controls
  count as unstable only when their status differs; progress callbacks never receive
  body samples; control rows without a counterpart are not reported as changes.

## 3.7.0 — Unreleased

- Fix the latency sparkline on large runs: it wrapped over many lines; it is now
  downsampled to 40 points, keeping each bucket's peak.
- `--table auto` is the new default: all rows up to 150, notable rows beyond.
- Add `--profile FILE`: JSON option defaults for a shared lab setup. A profile cannot set
  `allow-remote` or name another profile.
- `--save-terminal` writes self-contained HTML when the path ends in `.html`.
- Add `--explain-signals`: an offline reference of every signal with the thresholds in effect.
- Add a one-line glyph legend under the evidence table.
- Add 10 tests (109 total), including a 400-row report width check and Ctrl+C during the
  live dashboard.

## 3.6.0 — Unreleased

- Package the tool: modules move into a `firestorm/` package with `probe_packs.json` as
  package data, `pip install .` provides a `firestorm` command, and `python -m firestorm`
  works. `python main.py` remains as a launcher in the checkout.
- Add `--version`.
- CI installs the package and runs the installed command outside the checkout.

Breaking for importers: `import engine`, `import runner` and similar become
`from firestorm import engine`. `main.py` still re-exports the names it exposed before.

## 3.5.0 — Unreleased

- Add `--dry-run`: print the exact request order and where the budget cuts it; nothing is sent.
- Add `--probe GLOB` and `--delivery NAME` filters; controls follow the remaining deliveries.
- Add `--table all|notable|none` to shorten the printed evidence on large runs.
- Add `--markdown PATH`: a summary with counts, changes and notable rows.
- Add `--fail-on-change`: exit 3 when `--compare` finds a difference (exit 1 takes precedence).
- Add 9 workflow tests (95 total).

## 3.4.0 — Unreleased

- Add `--control-samples N`: repeat each neutral control, record `control_stability`, and
  require a probe to fall below the control's own noise floor before `body_divergence`
  is raised. Controls that disagree on status make comparisons inconclusive.
- Add `--rules FILE`: validated JSON with extra denial phrases and signal thresholds.
- Add `--compare PREVIOUS.csv`: a changes panel listing deliveries whose status, result,
  comparison or signals differ from an earlier run. No cause is inferred.
- Add `--json PATH`, `--list-packs` and `--describe` (the last two send no requests).
- Add a category × delivery coverage matrix to the report; label a status difference as
  "different status" so a high body similarity is not misread.
- Neutral controls now record their own signals, such as `reflected`.
- Record terminal output only when `--save-terminal` is used.
- Add CSV column `control_stability`.
- Add 22 feature tests (86 total), including the live dashboard on a pseudo-terminal.

## 3.3.0 — Unreleased

- Add a declarative observation rule engine (`rules.py`): additive, non-attributive
  signals for denial phrases, input reflection, auth challenges, `Retry-After`,
  redirects, content-type shifts, body divergence vs the neutral control and latency
  outliers. Every signal stays unconfirmed; `detect_blocked` keeps its exact contract.
- Record a bounded, behavioral header set (no `Server`/vendor values — no fingerprinting).
- Compute a body-similarity ratio against each neutral control, in-process only; response
  bodies are still never exported.
- Add CSV columns `content_type_class`, `signals` and `similarity`.
- Redesign the console: a full-screen live dashboard (counters, rolling feed, spinner)
  during interactive runs, and a rich report — run-summary cards, an observation
  distribution bar chart, a latency panel with a per-probe sparkline, a signals summary
  and a glyph-and-badge evidence table. `--plain` and SVG recording are preserved.
- Add 15 rule-engine and privacy regression tests (64 total) and refresh all recordings.

Vendor names remain informational, never a block signal; HTTP observations still never
measure WAF strength or confirm exploits.


## 3.2.0 — Unreleased

- Add 14 source-linked parser probes: six JSON, four XML and four repeated-parameter inputs.
- Add `--pack research` and three individual research packs; include all 26 reviewed inputs in the default core.
- Send repeated query/form fields as ordered pairs, and retain their shape in neutral controls.
- Preserve raw JSON bytes for duplicate members, Unicode escapes and deliberately malformed inputs.
- Add bounded local parser fixtures, a reproducible 26-request research demo and 12 regression tests (49 total).
- Document primary research sources, fixture policies and attribution limits; refresh console recordings.


## 3.1.0 — Unreleased

- Add a console ASCII wordmark, coordinated colors, live request progress,
  phase-aware response ledger, summary counters and a terminal SVG recording.
- Add neutral controls per delivery profile; expose status/body-sample comparison
  while keeping every observation unconfirmed. Controls share the request budget.
- Add 12 reviewed probes with purpose, side effects and controlled local scenarios:
  reflection markers, Unicode/encoding normalization and bounded JSON/input checks.
- Make reviewed essentials the default; retain the 767-input source corpus behind
  an explicit `--pack legacy` selection with one exact duplicate removed at load.
- Preserve completed observations on cancellation and keep controls in CSV exports.
- Add original terminal recordings, actual console screenshots in README and tests
  for baseline uncertainty, cancellation, NFC/NFD, encoding layers and application
  validation. No web UI is shipped.

Breaking: the default corpus is now the reviewed core pack; controls consume
requests by default. CSV adds phase, baseline and sample-comparison fields. Use
`--pack legacy --no-baseline` only when intentionally reproducing older lab behavior.

## 3.0.0 — Unreleased

- Replace blocked/passed verdicts and strong/moderate/weak scores with explicit,
  unconfirmed HTTP observations. Preserve server errors and rate-limit evidence.
- Fix custom status handling; keep redirects, 429 and 5xx distinct from signals.
- Preserve each delivery's status and reason instead of mixing methods.
- Add loopback target defaults, explicit remote-lab opt-in, request budget,
  pacing, timeout and bounded body reading. Stop immediately after 429.
- Disable redirects, ambient proxies, netrc, retries and cookie carryover.
- Constrain probes to the configured endpoint; skip raw/framing overrides.
- Remove unreliable vendor fingerprinting and unrequested trigger probes.
- Separate legacy payload data and input helpers from the request/report code.
- Preserve JSON delivery metadata and neutralize spreadsheet formula prefixes.
- Minimize exported response data; add confirmation and truncation metadata.
- Add controlled local fixture, regression/end-to-end tests, reproducible terminal
  demo, CI and dependency/secret checks. Update Requests to 2.33.0.
- Rewrite README around measured scope; remove stale screenshot, nonexistent
  launcher/license links and unsupported coverage claims.

Breaking: CLI options, result labels, CSV schema, path delivery and defaults have
changed. No exploit confirmation or WAF effectiveness measurement is performed.
