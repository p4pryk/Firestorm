# FIRESTORM

**A console response observatory for authorized HTTP labs.** Send focused probe
inputs, compare each delivery with a neutral control, and inspect the evidence.
HTTP status codes are observations, not proof of an exploit or a WAF block.

Firestorm stays in your terminal and makes the evidence easy to read: a gradient
ASCII wordmark, a full-screen **live dashboard** while it runs (observation counters,
a rolling feed and a spinner), then a rich report — run-summary cards, an **observation
distribution bar chart**, a **latency panel with a per-probe sparkline**, a signals
summary, a **category × delivery coverage matrix** and a glyph-and-badge evidence table
with neutral-control comparison. Point it at an earlier CSV and it also shows **what
changed since that run**. No web UI,
hosted service, API key or AI integration is required; `--plain` and SVG recording stay
available for logs and screenshots.

[Quick start](#install-and-try-it) · [Console preview](#console-preview) ·
[Recipes](#recipes) · [Probe packs](#focused-probe-packs) ·
[Results](#read-the-observations) · [Expectations](#check-expectations) ·
[Compare runs](#compare-two-runs) · [Tests](#regression-tests)

## Console preview

### Response map: signals, redirects and a controlled stop

![Actual Firestorm console: gradient ASCII wordmark, run-summary cards, observation distribution bar chart, latency sparkline, signals panel and a glyph-coded evidence table](docs/images/terminal.png)

This actual local run sends **25 requests: 3 neutral controls + 22 probe deliveries**.
It stops on HTTP 429. The six block signals remain unconfirmed; HTTP 200, 403,
418, 302 and 503 are recorded as distinct observations rather than a WAF score. The
distribution chart, latency sparkline and per-row signal badges are all views of the
same evidence, never a verdict.
[Full-size screenshot](docs/images/terminal.png) ·
[Terminal SVG](docs/images/terminal.svg) · [Transcript](examples/demo.txt) ·
[CSV evidence](examples/demo-results.csv)

### Input boundaries: application errors stay ambiguous

![Actual Firestorm console: neutral controls return 200 while bounded input probes receive application validation errors](docs/images/boundaries.png)

This run sends **12 requests: 4 neutral controls + 8 probe deliveries**. The fixture
returns HTTP 400, 413 and 422 for input validation. Firestorm records the differences
from the controls as **ambiguous**, without claiming a confirmed WAF block.
[Full-size screenshot](docs/images/boundaries.png) ·
[Terminal SVG](docs/images/boundaries.svg) ·
[Transcript](examples/boundaries-demo.txt) · [CSV evidence](examples/boundaries-results.csv)

### Run comparison: what changed since last time

![Actual Firestorm console: the same demo run compared with an earlier CSV, listing three deliveries whose result changed](docs/images/compare.png)

The same demo pack, run again without `--block-status 418` and compared with the first
run's CSV. Three deliveries changed from `block_signal` to `ambiguous`. Firestorm
reports the difference and does not guess its cause.
[Full-size screenshot](docs/images/compare.png) ·
[Terminal SVG](docs/images/compare.svg) · [Transcript](examples/compare-demo.txt) ·
[Markdown report](examples/compare-report.md)

### Expectations: check what you wrote down

![Actual Firestorm console in quiet mode: a one-sentence summary and an expectations panel listing three deliveries whose result was ambiguous instead of the expected block signal](docs/images/expect.png)

The demo pack without `--block-status 418`, checked with `--expect` in `--quiet` mode.
Three deliveries did not match what the file expects, so the command also exits 4 on a
run without errors. [Terminal SVG](docs/images/expect.svg) ·
[Transcript](examples/expect-demo.txt) ·
[Expectations file](examples/expectations.example.json)

### Deliveries: the same input, answered differently

![Actual Firestorm console: two inputs that received HTTP 403 as a query string and HTTP 200 as a form or JSON body, listed side by side](docs/images/deliveries.png)

A lab path that denies every `GET` and accepts every `POST`. When one input is not
answered with the same status and result on every delivery, the report lists it with its
state per delivery; the cause is not inferred. The same command wrote the run down as an
expectations file with `--write-expectations`.
[Terminal SVG](docs/images/deliveries.svg) · [Transcript](examples/deliveries-demo.txt) ·
[Written expectations](examples/deliveries-expectations.json)

### Trend: several saved runs side by side

![Actual Firestorm console: three saved runs lined up, with the three deliveries whose result changed between them](docs/images/trend.png)

Three real demo runs, the second one without the configured status. `--trend` reads the
saved CSVs, sends nothing, and underlines each state that differs from the run before.
[Terminal SVG](docs/images/trend.svg) · [Transcript](examples/trend-demo.txt)

### HTML report: one file to share

![Firestorm HTML report in a browser: summary cards, observation distribution, signal meanings, coverage matrix and response groups](docs/images/html-report.png)

`--html report.html` writes the same run as one self-contained page for a ticket or a
review. It has no scripts and loads nothing from the network, follows the reader's light
or dark preference, and prints cleanly.
[Full-size screenshot](docs/images/html-report.png) ·
[HTML file](examples/compare-report.html)

All screenshots show real local fixture runs. The PNGs were rasterized from the
actual terminal SVG recordings, not assembled as mockups. See the quick start below
to reproduce them.

## Install and try it

Requires Python 3.10+. Runtime dependencies are Requests and Rich. Installing the
checkout gives you a `firestorm` command; `python -m firestorm` and, inside the checkout,
`python main.py` run the same program, and the examples below use the last form. The
package is installed from source and is not published to a package index.

```sh
git clone https://github.com/p4pryk/Firestorm.git
cd Firestorm
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
python -m unittest discover -v
```

The fastest look is the built-in demo. It starts a loopback-only fixture inside the
process, runs the demo pack against it and prints the full report; no target, second
terminal or file output is involved:

```sh
python main.py --demo                     # or: firestorm --demo
python main.py --demo --pack research     # any reviewed pack against its local scenario
```

Running the command with no arguments prints a short getting-started screen.

To keep a fixture running for your own experiments, start it in one terminal:

```sh
python -m firestorm.fixture --port 8765
```

Run Firestorm in another:

```sh
python main.py --url http://127.0.0.1:8765/ --pack demo \
  --block-status 418 --interval 0.05 --csv demo-results.csv
```

The demo intentionally returns **exit 1** because it includes 503 and 429.
See the actual [transcript](examples/demo.txt) and [CSV](examples/demo-results.csv).
Generate the documented local runs and their original terminal SVG recordings:

```sh
python -m examples.record_demo
```

Rich renders the wordmark, live progress, summary and result tables directly in
the terminal. `--plain` disables colors; `--save-terminal output.svg` saves the
actual rendering, and a path ending in `.html` saves a self-contained HTML page instead. Narrow terminals use a compact wordmark. The documented
screenshots use 132 columns; ordinary 80-column output was also checked.

## Recipes

Each command below is complete. Replace the URL with your own authorized lab endpoint.

| Goal | Command |
|---|---|
| See it work, no target needed | `firestorm --demo` |
| Preview the exact requests first | `firestorm --url http://127.0.0.1:8080/ --dry-run` |
| Run and share one HTML file | `firestorm --url http://127.0.0.1:8080/ --html report.html` |
| Keep a baseline, then see what a rule change did | `firestorm --url … --csv before.csv`, change the rule, then `firestorm --url … --csv after.csv --compare before.csv` |
| Compare two saved runs later, offline | `firestorm --from-csv after.csv --compare before.csv --html report.html` |
| Write down what you expect and check it | `firestorm --url … --expect expectations.json` (exit 4 when unmet) |
| Turn today's run into tomorrow's check | `firestorm --url … --write-expectations expectations.json`, review the file, then `--expect expectations.json` |
| Understand one row of a saved run | `firestorm --from-csv run.csv --quiet --explain 13` |
| Find flaky behaviour | `firestorm --url … --repeat 3 --control-samples 3 --max-requests 200` |
| See which deliveries changed over several runs | `firestorm --trend mon.csv tue.csv wed.csv` |
| Gate a pipeline | `firestorm --url … --quiet --expect e.json --compare base.csv --fail-on-change --junit junit.xml --max-time 120` |

A complete pipeline job is in
[examples/ci-pipeline.example.yml](examples/ci-pipeline.example.yml).

Shell completion for the options:

```sh
firestorm --completion bash > ~/.local/share/bash-completion/completions/firestorm
source <(firestorm --completion zsh)   # in ~/.zshrc, after compinit
firestorm --completion fish > ~/.config/fish/completions/firestorm.fish
```

## Focused probe packs

The default `--pack core` contains **26 reviewed inputs**, grouped into six
small packs. The 14 research additions can also be selected together with
`--pack research`. Each entry has a goal, delivery metadata, possible side effects and
a controlled local fixture scenario in [firestorm/probe_packs.json](firestorm/probe_packs.json).

| Pack | Inputs | What it observes | Local fixture endpoint |
|---|---:|---|---|
| `reflection` | 4 | Inert markup and template-like markers, cookie and dedicated header delivery | `/marker` |
| `normalization` | 4 | Percent-encoding layers and canonically equivalent NFC/NFD Unicode | `/normalization` |
| `boundaries` | 4 | Delimiters, JSON null/array types and a bounded 273-character marker | `/boundary` |
| `json_parsing` | 6 | Duplicate members, escaped keys/values, literal NUL and a trailing comma | `/json-parser` |
| `xml_parsing` | 4 | CDATA, numeric character references, comment-separated text and namespaces | `/xml-parser` |
| `parameter_pollution` | 4 | Ordered duplicate query/form fields and mixed scalar/array names | `/parameters` |
| `research` | 14 | The three research packs above, across JSON, XML and query/form delivery | `/research` |
| `demo` | 8 | Canned 200/403/418/302/503/429 responses and vendor-name false positives | `/` |
| `legacy` | 766 | Opt-in legacy corpus after exact per-category name/value/delivery deduplication | Disposable labs only |

Browse the packs offline before sending anything. Neither command opens a connection:

```sh
python main.py --list-packs                    # packs, input counts, planned requests
python main.py --describe --pack reflection    # every input: delivery, goal, side effects
```

The reviewed packs avoid external callbacks, destructive commands, resource
flooding and authentication impersonation. Template-like markers may still be
interpreted by an application. Read each input before using it outside the fixture.
These are response-behavior probes, not independently verified exploit coverage.

```sh
python main.py --url http://127.0.0.1:8765/marker --pack reflection
python main.py --url http://127.0.0.1:8765/normalization --pack normalization
python main.py --url http://127.0.0.1:8765/boundary --pack boundaries
```

`firestorm/payloads.py` preserves the original 767 inputs in 29 categories for offline
inspection. `--pack legacy` removes one exact per-category duplicate. Remaining
cross-category and normalized similarities are intentionally visible to the audit:

```sh
python main.py --audit-payloads
python main.py --url http://127.0.0.1:8765/ --pack legacy --category xss --max-requests 6
```

The legacy corpus includes state-changing, delay, callback and resource-intensive
inputs. Only use it in a reviewed, disposable, authorized lab. Category names are
input labels, not evidence of coverage of 29 vulnerability classes. Prompt strings
do not constitute AI security evaluation.

## Research additions — reviewed 17 October 2026

The new packs target **parser discrepancies**, motivated by
[WAFFLED (ACSAC 2025)](https://arxiv.org/html/2503.10846v2). That work studies
request-structure differences between filters and application parsers. Firestorm
uses small original marker inputs and local parser fixtures; it does not reproduce
the paper's WAF evaluation or claim its bypass results.

- **JSON:** duplicate members in both orders, escaped member names/values, a literal
  NUL before the colon and a trailing comma. Duplicate-member interoperability and
  JSON grammar are documented in [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259.html).
  The literal-NUL wrapper case follows the mutation class discussed in WAFFLED.
- **XML:** CDATA, numeric character references, a comment splitting text and a
  namespace-qualified element, grounded in [XML 1.0](https://www.w3.org/TR/xml/)
  and [Namespaces in XML](https://www.w3.org/TR/xml-names/).
- **HTTP parameters:** repeated fields in different orders, three values, and
  scalar/array-style names, based on
  [OWASP WSTG's parameter-pollution methodology](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/07-Input_Validation_Testing/04-Testing_for_HTTP_Parameter_Pollution/).
  They are sent as actual ordered query/form pairs, not a query string hidden
  inside one `q` value. A `q[]` name is not interpreted as an array by this client.

The 14 inputs produce **18 probe deliveries plus 8 neutral controls** when run
together. Every new input carries source links in `firestorm/probe_packs.json`; the
[research record](docs/payload-research.json) lists selected sources and scope decisions.

```sh
# With the local fixture running in another terminal:
python main.py --url http://127.0.0.1:8765/research --pack research

# Individual formats:
python main.py --url http://127.0.0.1:8765/json-parser --pack json_parsing
python main.py --url http://127.0.0.1:8765/xml-parser --pack xml_parsing
python main.py --url http://127.0.0.1:8765/parameters --pack parameter_pollution
```

[Actual research-run transcript](examples/research-demo.txt) ·
[CSV evidence](examples/research-results.csv) ·
[Screenshot](docs/images/research.png) · [Recorded terminal](docs/images/research.svg)

The fixture preserves duplicate JSON members, reports ordered parameter pairs,
parses XML text and rejects malformed JSON. Its XML route refuses DTDs and entity
declarations before parsing. No marker is executed. These cases are new to
Firestorm; some underlying techniques are established rather than newly discovered.
No multipart fuzzing, raw HTTP desynchronization or shared-cache poisoning is added.

## Read the observations

| Result | What was observed |
|---|---|
| `block_signal` | A configured status or denial phrase. Application text or reflection may produce the same signal. |
| `no_block_signal` | HTTP 2xx without the selected signals. Processing and exploit success remain unknown. |
| `redirect` | HTTP 3xx; never followed. No open redirect or bypass is confirmed. |
| `ambiguous` | Other responses, including 401/403/406 and application validation errors. Attribution is unknown. |
| `rate_limited` | HTTP 429; source unknown. The remaining run stops, without retries or evasion. |
| `server_error` | HTTP 5xx; recorded as evidence, never dismissed as harmless. |
| `transport_error` | No HTTP headers: timeout, connection or TLS failure. |
| `skipped` | Unsupported delivery, input that cannot be encoded as HTTP, cancellation or exhausted budget. No request sent for this row. |

Every row has `confirmation=unconfirmed`. Configuring `--block-status 403,418,444`
adds **observed signal statuses**, not ground truth. 429, redirects and 5xx retain
their own categories even if configured as signals. Vendor names and attack
keywords alone are not block signals. There is no WAF strength score or product
fingerprinting. Correlate observations with independent WAF logs, application
instrumentation and separate authorized validation before making a security claim.

### Additive signals

Alongside the single `result`, each row carries a `signals` column: zero or more
**additive observations** from the rule engine in [firestorm/rules.py](firestorm/rules.py). They add
context; they never upgrade a row to a confirmed block or exploit. All thresholds and
phrase lists live in that one small, auditable file.

| Signal | What was observed |
|---|---|
| `denial_phrase` / `configured_status` | A curated interstitial phrase, or a status you passed to `--block-status`. Application text and reflection produce the same thing. |
| `reflected` | The probe's longest marker token (≥ 6 chars) appears in the sampled body. Reflection, logging echo or a static page can all explain it. |
| `auth_challenge` | HTTP 401/403/406, or a `WWW-Authenticate` header. Authentication, not necessarily filtering. |
| `retry_after` / `rate_limit` | A `Retry-After` header, or HTTP 429. Source unknown. |
| `redirect` | HTTP 3xx; `Location` noted, never followed. |
| `status_shift` | The HTTP status differs from the neutral control's (e.g. `200 → 403`). Not reported when the control itself was denied or unstable. |
| `watch_<name>` | A phrase you listed under `watch_phrases.<name>` in a rules file is in the sampled body. Informational: it never changes a result and does not make a row notable on its own. |
| `content_type_shift` | The response content-type family differs from the neutral control's (e.g. `html → json`). |
| `body_divergence` | The sampled body is below a `0.90` similarity ratio against the neutral control. Dynamic content, reflection and validation all cause divergence. |
| `inconsistent` | With `--repeat`: the same delivery did not get the same status and body sample every time. Rate limiting, caching, load balancing or a stateful filter can all cause it. |
| `attempt_error` | With `--repeat`: a later attempt ended in a transport error, a server error or a 429 although the first did not. The run exits 1. |
| `latency_outlier` | A delivery ≥ 300 ms that is ≥ 3× its control's time. Timing, not attribution. |
| `vendor_string` | A vendor name appears in the body. **Informational only — explicitly not a block signal.** |
| `cache_hit` | The response has an `Age` header above zero. A cached copy may not reflect this request, so its comparison is weaker. |
| `timeout`, `connection_reset`, `connection_failed`, `tls_error` | The kind of transport failure on a row with no HTTP headers. It names what happened, not why: a filter, the server and the network can all drop or reset a connection. |

A neutral control can carry signals too. If the control is `reflected`, the endpoint
echoes any input, and a reflected probe says little on its own.

### Tune the rules

`--rules FILE` loads a JSON file that adjusts the rule engine for one lab. See
[examples/rules.example.json](examples/rules.example.json):

| Key | Meaning / default |
|---|---|
| `denial_phrases` | Up to 50 extra phrases (4–200 characters, matched case-insensitively) |
| `replace_denial_phrases` | `true` uses only your phrases; default `false` adds them to the built-in list |
| `divergence_ratio` | Similarity below this raises `body_divergence`; default `0.90` |
| `watch_phrases` | Object of up to 10 names, each with 1–20 phrases. A match adds the signal `watch_<name>` (shown as "watch: name") and never changes a result. Use it for text you want to spot, such as a challenge or maintenance page |
| `latency_factor`, `latency_floor_ms` | Both must be exceeded for `latency_outlier`; defaults `3` and `300` |

Unknown keys and out-of-range values are rejected before any request is sent. A custom
phrase is still only a signal. If the neutral control matches it too, comparisons are
reported as `baseline_inconclusive`.

`python main.py --explain-signals` prints this reference in the terminal with the
thresholds currently in effect, including any `--rules` file. It sends nothing.

Header inspection is behavioral and bounded: only `Location`, `WWW-Authenticate`,
`Retry-After`, `Content-Type` and `Age` are read. `Server` and other vendor-identifying
headers are never captured, so the tool does not drift into product fingerprinting.

## Neutral controls and comparison

By default, Firestorm sends a harmless `firestorm-control` input once per delivery
profile, then reuses that control within the run. Profile keys include the method,
field names and header names. Ordered query/form controls also preserve repeated
field counts and ordering. A query parameter and a JSON body do not share a
control. JSON/XML, cookie and header controls preserve their transport shape,
not the original semantic schema. Controls consume the same request budget and
appear as `phase=baseline` rows in both the table and CSV.

| Comparison | Interpretation |
|---|---|
| `same_sample` | Status and SHA-256 of complete sampled bodies match. Static pages, ignored fields and stable denials can explain a match. |
| `different_sample` | Status or sampled body differs. Dynamic content, reflection, validation and filtering can all explain it. |
| `baseline_inconclusive` | The neutral control itself returned a denial signal, redirect or error. Normal behavior was not established. |
| `incomplete_sample` | Missing or truncated response data; no complete match is claimed. |
| `unavailable` | The neutral control did not return HTTP headers. |
| `not_collected` | Controls were disabled (`--no-baseline`) or delivery was unsupported. |

A `different_sample` row also records a `similarity` ratio (0–1) from a bounded
SequenceMatcher comparison of the two body samples, computed in-process only — the
bodies themselves are never retained or exported. The report shows it as a percentage
next to the comparison, and a ratio below `0.90` raises the `body_divergence` signal.

### Response groups

Rows that received the same HTTP status and a byte-identical complete body sample share
a `response_group` letter (`A`, `B`, …, in order of first appearance). The report lists
the groups with their status, size and row counts, and the evidence table shows each
row's letter. This answers a common question quickly: a group that also contains neutral
controls is the endpoint's ordinary response, and a group shared by many different probes
is one page served to all of them, whether that page is an application error, a
validation message or a denial. Truncated and missing samples get no group. Only hashes
are compared; no body content is shown or exported.

### Control stability

`--repeat N` (1–5, default 1) sends each probe delivery N times. The first response is
the row; the others only measure agreement. The CSV columns `attempts` and
`attempts_agree` record how many were sent and how many had the same status and body
sample as the first, and a disagreement adds the `inconsistent` signal. Every repeat
counts against `--max-requests`, and `--dry-run` shows them.

One control does not measure stability over time. `--control-samples N` (1–5, default 1)
sends each neutral control N times and records how similar those samples are to each
other as `control_stability`. That figure is the page's own noise floor:

- A probe counts as divergent only when its similarity is below both the configured
  ratio and the control's stability minus `0.05`. A page that varies by 40% between
  identical requests no longer flags every probe.
- If the samples disagree on HTTP status, stability is `0` and comparisons against that
  control are `baseline_inconclusive`.

Every extra sample is a real request and counts against `--max-requests`. Differences
are still not normalized for timestamps, nonces, ordering or reflected input. Similarity is not proof of
processing, safety or bypass. Controls can trigger validation if an endpoint expects
a specific schema; Firestorm reports that uncertainty rather than inventing a verdict.

## Compare two runs

`--compare PREVIOUS.csv` reads an earlier Firestorm CSV and adds a **changes** panel:
deliveries whose status, result, comparison or signals differ, plus deliveries present
in only one of the runs. `latency_outlier` is ignored here because timing varies between
runs. Columns missing from an older CSV are skipped, not reported as changes.

```sh
python main.py --url http://127.0.0.1:8765/ --pack demo --csv before.csv
# ... change the lab configuration ...
python main.py --url http://127.0.0.1:8765/ --pack demo --csv after.csv --compare before.csv
```

`--compare` and `--csv` may name the same file: the earlier run is read before it is
overwritten. A change says the two responses differed. It does not say whether a filter
rule, an application deploy, a cache or ordinary nondeterminism caused it.

`--json PATH` writes the same minimized rows as the CSV together with result and signal
counts and, with `--compare`, the change list. `--markdown PATH` writes a summary for a
ticket or review: counts, changes and the notable rows. `--html PATH` writes a
self-contained page with the summary, signal meanings, a latency chart, coverage matrix,
response groups, changes, expectations and every row, with filter buttons for notable rows
and each result. Its content security policy allows only its own stylesheet: no
scripts, images, fonts or network requests. None of the three includes response bodies
or input values.

### Trend across saved runs

`--trend` lines up 2–20 results CSVs, oldest first, and lists every delivery whose status
or result was not the same in all of them, with its state in each run. It sends nothing.

```sh
python main.py --trend monday.csv tuesday.csv wednesday.csv --json trend.json
```

With `--fail-on-change` it exits 3 when any delivery changed. `--markdown trend.md` writes
the same tables for a ticket. `--trend` accepts only
`--json`, `--markdown`, `--save-terminal`, `--fail-on-change` and `--plain`; any other option is
rejected instead of being ignored.

`--junit PATH` writes JUnit XML for pipelines that display test reports. It contains one
case for the run itself (an error on a 429, transport or server error), one per
`--expect` rule and one per delivery that changed under `--compare`. A passing case is a
matched expectation or an unchanged observation, not a security pass.

### Render a saved run again

`--from-csv FILE` rebuilds the report from a results CSV and sends nothing, so it needs no
target. Use it to compare two saved runs, or to produce an HTML or Markdown report later
or on another machine:

```sh
python main.py --from-csv after.csv --compare before.csv --html report.html --fail-on-change
```

The endpoint, stop reason and total time are not stored in the CSV, so an offline report
shows them as not recorded. Exit codes are 0, 2 for an unreadable file, 3 with
`--fail-on-change` and 4 with an unmet `--expect`; exit 1 is reserved for live runs. A
report path that names a file the same command reads is refused. `--csv` is written only when given.
Options that only shape a live run, such as `--category`, `--probe`, `--pack` or
`--repeat`, are rejected here instead of being ignored.

`--fail-on-change` turns the comparison into a check for a pipeline: the run exits **3**
when any delivery changed, appeared or disappeared. Exit 1 (a 429, transport or server
error) takes precedence, because such a run is not a clean comparison.

```sh
python main.py --url http://127.0.0.1:8765/marker --pack reflection --table none \
  --csv baseline.csv --compare baseline.csv --fail-on-change --markdown report.md
```

## Check expectations

`--expect FILE` checks the run against statements you wrote down about your lab, for
example after changing a filter rule. Each entry selects probe rows and says what you
expect to observe; see
[examples/expectations.example.json](examples/expectations.example.json).

```json
{"expectations": [
  {"probe": "inert_markup_*", "status": 403, "signals": ["auth_challenge"]},
  {"probe": "cookie_marker", "delivery": "GET+Cookie", "result": ["no_block_signal", "ambiguous"]}
]}
```

| Key | Meaning |
|---|---|
| `probe` | Required. Input name or glob (`*`, `?`, `[abc]`; write a literal `[` as `[[]`) |
| `category`, `delivery` | Optional. Category glob and one delivery such as `GET+Query` |
| `result`, `status`, `comparison` | One value or a list; the row must have one of them |
| `signals`, `not_signals` | Signal codes that must all be present, or must all be absent. Unknown codes are rejected, so a typo cannot pass silently |
| `note` | Optional text for your own reference |

The report lists the rows that did not match and the rules that matched no row at all,
which is different from being met. The CSV column `expectation` holds `met` or `unmet`.
The command exits **4** when anything is unmet or unmatched; exit 1 takes precedence and
exit 4 comes before `--fail-on-change`'s 3. It also works on a saved run:
`--from-csv run.csv --expect expectations.json`.

### Write the file from a run

`--write-expectations FILE` writes the finished run (or a saved one, with `--from-csv`) as
an expectations file: the result and status of each input, as one entry when every
delivery was answered alike and one entry per delivery otherwise.

```sh
python main.py --url http://127.0.0.1:8080/ --write-expectations expectations.json
python main.py --url http://127.0.0.1:8080/ --expect expectations.json   # later
```

Rows that got no repeatable response — skipped, transport error, rate limited — are left
out and counted. The file records what that one run observed, not what is correct: read
it, delete what you do not mean and keep the rest. A file may hold up to 1000 entries. The
path may not be a file the same command reads.

An expectation is your statement. A met one confirms neither a WAF block nor that the
application is safe, and an unmet one says the response differed, not why.

## Profiles

`--profile FILE` reads option defaults from a JSON object, so a team can share one lab
setup. Keys are the long option names; see
[examples/profile.example.json](examples/profile.example.json). Anything given on the
command line overrides the profile, and repeatable options add to it.

```sh
python main.py --profile examples/profile.example.json --dry-run
```

A profile cannot set `allow-remote` or name another profile: a remote target always needs
`--allow-remote` typed on the command line. Unknown keys are rejected before any request.
`--url` or `--host` on the command line replaces the profile's target, and `--csv` or
`--no-csv` replaces its CSV choice. Any other switch a profile turns on (for example
`plain`) stays on; remove it from the profile to turn it off.

## Plan and narrow a run

`--dry-run` prints the exact request order, including neutral controls, and marks what
the budget would cut off. Nothing is sent.

```sh
python main.py --url http://127.0.0.1:8765/ --pack core --max-requests 40 --dry-run
```

`--probe GLOB` keeps inputs whose name matches a shell-style pattern, and `--delivery`
keeps only the named delivery methods (`GET+Query`, `POST+Form`, `POST+JSON`, `POST+XML`,
`GET+Cookie`, `GET+Header`). Both are repeatable and combine with `--pack` and
`--category`. Controls are sent only for deliveries that remain.

```sh
python main.py --url http://127.0.0.1:8765/marker --probe '*_marker' --delivery GET+Query
```

By default (`--table auto`) every row is printed for runs of up to 150 rows, and larger
runs print the notable rows only. `--table notable` prints only rows worth reading first: anything other than a probe that
quietly matched its control. `--table none` prints the summary panels alone. The CSV and
JSON always contain every row.

## Scope and controls

Default scope is a literal loopback IP (`127.0.0.1` or `[::1]`). Use only owned or
explicitly authorized isolated labs. No automated test sends probes to external sites.

| Option | Behavior / default |
|---|---|
| `--url` | Exact HTTP(S) endpoint; no credentials, query or fragment |
| `--allow-remote` | Explicit opt-in for an authorized remote lab; ownership/isolation is not verified |
| `--host`, `--port` | Legacy HTTP target syntax; prefer `--url` for HTTPS/IPv6 |
| `--pack` | `core` by default; individual reviewed packs, `research`, `demo` or opt-in `legacy` |
| `--category` | Repeatable category filter; unknown names fail before networking |
| `--max-requests` | Positive attempt budget, default 100, shared by controls and probes |
| `--interval` | Minimum seconds between request starts, default 0.2; one worker |
| `--timeout` | Positive connect/read timeout, default 5 seconds |
| `--block-status` | Optional comma-separated status signals, never confirmations |
| `--no-baseline` | Explicitly disable controls and comparison |
| `--repeat` | Send each probe delivery 1–5 times and record whether the responses agree; default 1 |
| `--expect` | JSON file of expected observations per probe; exit 4 when one is unmet |
| `--write-expectations` | Write this run's result and status per input as an `--expect` file to review and keep |
| `--control-samples` | Send each neutral control 1–5 times and record its stability; default 1 |
| `--rules` | JSON file with extra denial phrases and signal thresholds |
| `--compare` | Earlier Firestorm CSV; report what changed since that run |
| `--json`, `--markdown`, `--html`, `--junit` | Also write a JSON report, a Markdown summary, a self-contained HTML report or JUnit XML |
| `--trend` | Line up 2–20 saved results CSVs and list deliveries that changed; sends nothing |
| `--max-time` | Stop starting new requests after this many seconds; default no limit |
| `--explain` | Describe one row number in words: why it got its result, what each signal means, which rows share its response; repeatable |
| `--quiet` | Print the one-line summary and any `--compare`/`--expect` checks, not the full report |
| `--from-csv` | Render a saved results CSV again; sends nothing and needs no target |
| `--fail-on-change` | With `--compare`: exit 3 if anything changed |
| `--probe`, `--delivery` | Repeatable filters by input-name glob and delivery method |
| `--dry-run` | Print the planned requests and send nothing |
| `--table` | `auto` (default: all rows up to 150, notable beyond), `all`, `notable` or `none` |
| `--profile` | JSON file of option defaults; options on the command line win |
| `--demo` | Run a pack against the built-in loopback fixture; no target is accepted |
| `--list-packs`, `--describe` | Show the packs, or every input of `--pack`, and exit without networking |
| `--explain-signals` | Show what each signal means, with `--rules` applied, and exit |
| `--payloads-only` | Replace the selected pack with a local JSON/CSV/TXT/TSV file |
| `--extra-payloads` | Repeatable imports with exact/near-duplicate suppression |
| `--csv`, `--no-csv` | Output path (default `firestorm-results.csv`) or disable export |
| `--plain`, `--save-terminal` | Colorless output, or an SVG (or `.html`) recording of actual terminal output |

Redirects, environment proxies, `.netrc` authentication, automatic retries and
cookie carryover are disabled. TLS verification remains enabled. A 429, including
one received by a neutral control, stops the entire run. Ctrl+C retains completed
rows and exports them before exit 130. An in-flight interrupted request may have
been sent without a completed observation.

Host/framing/connection overrides and raw requests are skipped. Path-labeled inputs
use `file=` at the exact endpoint; paths are not enumerated or mutated. Standard
HTTP normalization still occurs. There is no raw smuggling, WebSocket/HTTP2 frame,
browser JavaScript or autonomous exploit scanner. DNS is not IP-pinned for remote
labs; these controls constrain the client, not downstream application callbacks.

The body reader checks elapsed time between chunks and samples at most 64 KiB of
decompressed data. Signals beyond the sample may be missed. Timeout is not a strict
wall-clock deadline. If headers arrive but body transfer fails, status evidence is
retained and the reason records the read failure.

## Inputs and exported data

Standard inputs create separate GET query, POST form and POST JSON observations.
JSON, XML, cookie and custom-header metadata selects a dedicated delivery. Methods
are never collapsed into a single payload-level verdict. JSON preserves metadata:

```json
{"lab": [{"name": "header_probe", "value": "marker", "header_name": "X-Probe"}]}
```

For repeated fields, use `"method": "parameters"` and a `"parameters"` array of
`[name, value]` pairs. The `value` field remains a descriptive string for imports;
transport uses the ordered pairs. Up to 16 string pairs are accepted. Each such
input creates one GET query and one POST form observation. JSON/XML `value`
strings are sent as UTF-8 bytes, retaining duplicate keys, escapes and invalid syntax.

Also accepted: a JSON list with `category`, CSV `category,name,value`, and text
`category|name|value` (or tabs). CSV/text supports the basic fields. Malformed rows
are ignored and an empty selection is rejected. When rows are ignored, or an extra
import drops inputs as duplicates, a `Note:` line on standard error says how many. Similarity suppression is heuristic
and can remove meaningful variations from extra imports.

CSV includes row ID, phase, category, name, method, status, result, reason,
confirmation, elapsed milliseconds, sampled byte count, truncation flag, sample
SHA-256, baseline status/result, comparison, content-type class, the additive
`signals` list, the baseline `similarity` ratio, `control_stability` and `response_group`. Response bodies, cookies, payload
values and redirect locations are not exported. A hash permits sample correlation;
it is not a redaction or anonymization guarantee. Keep operator-supplied labels free
of secrets. Spreadsheet formula prefixes are neutralized.

`--max-time SECONDS` bounds the whole run by the clock as well: once it has passed, no
new request starts — the pacing interval is not waited out past the limit — and the stop
reason is `time limit reached`. A request already in
flight still ends by `--timeout`.

A budget can stop midway through an input's deliveries. Unvisited inputs are not
invented as observations. Exit 0 means no recorded transport/server error or 429,
**not a security pass**; 1 means one of those conditions, 2 invalid input/output,
3 a change found by `--compare --fail-on-change`, 4 an unmet expectation from `--expect`,
and 130 interruption.

## Development and validation

```sh
python -W error::ResourceWarning -m unittest discover -v
ruff check .
pip-audit -r requirements.txt
gitleaks dir . --redact --no-banner
```

### Regression tests

**192 test cases pass locally on Python 3.13.** The suite includes
23 original engine/CLI cases, 14 baseline/pack cases in
[tests/test_runner.py](tests/test_runner.py), **12 research regression cases** in
[tests/test_research_packs.py](tests/test_research_packs.py), **15 rule-engine and
privacy cases** in [tests/test_rules.py](tests/test_rules.py), and **128 feature cases** in
[tests/test_features.py](tests/test_features.py).
These are regression tests for actual behavior, separate from the 26 probe
inputs shipped in the reviewed packs.

| Baseline/pack regression area | Cases | What is checked |
|---|---:|---|
| Neutral controls and comparison | 6 | Profile-specific reuse, different field names, same/different responses, denied or truncated controls and explicit no-baseline mode |
| Stopping and request budgets | 4 | A 429 during a control, controls consuming the budget, operator cancellation and Ctrl+C retaining completed evidence |
| Reviewed local scenarios | 3 | Every reviewed input, NFC/NFD and percent-encoding equivalence, and JSON validation errors staying ambiguous |
| Legacy corpus loading | 1 | Exact duplicate suppression without changing the source corpus |

The 12 research cases check source metadata and duplicate inputs, exact JSON
byte preservation, duplicate-member order, escaped keys/values, invalid JSON,
XML text equivalence and DTD refusal, repeated query/form ordering, neutral-control
shape, invalid metadata, import preservation, default-pack scheduling and the CLI.
The full default pack fits the 100-request budget: **59 scheduled requests**.

The 15 rule-engine cases check that `detect_blocked` stays byte-for-byte compatible with
the new classifier, that denial phrases, reflection, header, content-type, divergence and
latency signals fire under the right conditions (and not otherwise), that vendor strings
stay informational, and that response bodies and working signal objects never leave the
scan (`_body`/`_signals` are stripped before any row is returned or exported).

The 128 feature cases cover repeated controls and their budget, the stability-adjusted
divergence threshold, rule-file loading and rejection, run comparison (including
formula-neutralized names and older CSVs), the JSON and Markdown exports, the offline pack listings, the
dry-run schedule matching the real request order, input and delivery filters, table modes,
`--fail-on-change` exit codes, a 400-row report staying within the terminal width, profiles
(including the refusal to widen scope), the HTML recording, the package entry points (`--version`, `python -m firestorm`,
bundled pack data, the `main.py` launcher) the signal reference, response groups, cache and transport-failure signals, import notes,
the built-in demo and getting-started screen, the HTML report (escaping, no scripts or external resources), offline rendering and comparison of saved CSVs, expectations and their exit code, repeated deliveries, the time limit, JUnit XML, the trend view, shell completion, the one-sentence summary and quiet mode, the live dashboard state, expectations written from a run, inputs answered differently by delivery, the trend Markdown export, regressions from a second and a third review, twelve review regressions (markup in names, oversized fields, unsendable inputs, profile precedence, Markdown escaping, input-file edge cases), and the live dashboard on a real pseudo-terminal, including Ctrl+C
restoring the terminal and keeping completed rows (POSIX only).

The existing [23 engine and CLI tests](tests/test_firestorm.py) cover classification,
custom statuses, redirects, timeouts, pacing, rate-limit stops, delivery methods,
body bounds, input metadata and CSV handling. All HTTP tests use the controlled
[loopback fixture](firestorm/fixture.py); test inputs are never executed by that fixture.

CI runs on Python 3.10 and 3.14 with lint, dependency auditing and a source-tree
secret scan. Tests exercise the real local fixture, neutral controls, rate-limit
stops, budgets, cancellation, encodings, JSON type validation, mixed methods,
redirect scope and CSV handling. GitHub Actions runs after publication; local
validation is reported separately. Forged legacy JWTs have exact inline Gitleaks
annotations; environments, bytecode and Git objects are excluded. This is not a
full historical secret audit.

See [CHANGELOG.md](CHANGELOG.md) for the intentional CLI/CSV changes since 2.x.
Author: [Patryk Skowron](https://github.com/p4pryk). No license file is present in
the repository; this README does not assert a license grant.
