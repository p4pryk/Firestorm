"""Firestorm: bounded HTTP probe observations for authorized lab testing."""

import hashlib
import ipaddress
import time
from urllib.parse import urlsplit

import requests

from . import __version__, rules

VERSION = __version__
# Response headers worth recording. Behavioral only: no Server/Via vendor values
# are captured, so the tool never drifts into product fingerprinting.
OBSERVED_HEADERS = ("location", "www-authenticate", "retry-after", "content-type", "age")
RESULTS = (
    "block_signal",
    "no_block_signal",
    "redirect",
    "ambiguous",
    "rate_limited",
    "server_error",
    "transport_error",
    "skipped",
)
FIELDS = (
    "category",
    "name",
    "method",
    "status",
    "result",
    "reason",
    "confirmation",
    "elapsed_ms",
    "body_bytes_sampled",
    "body_truncated",
    "phase",
    "sample_sha256",
    "baseline_status",
    "baseline_result",
    "comparison",
    "content_type_class",
    "signals",
    "similarity",
    "control_stability",
    "response_group",
    "attempts",
    "attempts_agree",
    "expectation",
)
BODY_LIMIT = 65536
DELIVERY_NAMES = ("GET+Query", "POST+Form", "POST+JSON", "POST+XML", "GET+Cookie", "GET+Header")


def transport_signal(exc):
    """Name the kind of transport failure. It describes the failure, not its cause."""
    if isinstance(exc, requests.exceptions.SSLError):
        code, detail = "tls_error", "TLS failure"
    elif isinstance(exc, requests.exceptions.Timeout):
        code, detail = "timeout", "no headers in time"
    elif isinstance(exc, requests.exceptions.ConnectionError):
        text = str(exc).lower()
        closed = any(mark in text for mark in ("reset", "aborted", "remotedisconnected", "closed connection"))
        code = "connection_reset" if closed else "connection_failed"
        detail = "closed before headers" if closed else "not established"
    else:
        return ()
    return (rules.Signal(code, rules.SIGNAL_LABELS[code], detail),)


def detect_blocked(status_code, body, custom_block_status=None):
    """Return observations only. Neither HTTP status nor text proves WAF action.

    Thin, byte-for-byte compatible wrapper over :func:`rules.classify`; the signal
    list is discarded here so existing callers keep the ``(result, reason)`` shape.
    """
    result, reason, _ = rules.classify(status_code, body, custom_block_status)
    return result, reason


def validate_target(url, allow_remote=False):
    parts = urlsplit(url)
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("invalid target port") from exc
    if (
        parts.scheme not in {"http", "https"}
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.fragment
        or parts.query
        or any(c.isspace() for c in url)
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise ValueError("use an HTTP(S) URL without credentials, query or fragment")
    if not allow_remote:
        try:
            local = ipaddress.ip_address(parts.hostname).is_loopback
        except ValueError:
            local = False
        if not local:
            raise ValueError("default scope is a literal loopback IP; remote labs require --allow-remote")
    return url


class ProbeClient:
    """One bounded request path: no redirects, proxy env, retries or cookie carryover."""

    def __init__(self, timeout=5, interval=0.2, max_requests=100, cancel=None, ruleset=None):
        self.timeout, self.interval, self.max_requests = timeout, interval, max_requests
        self.cancel = cancel
        self.ruleset = ruleset
        self.count = 0
        self.last_start = None
        self.stopped = False
        # Optional monotonic time after which no new request may start (--max-time).
        self.deadline = None
        self.timed_out = False
        self.session = requests.Session()
        self.session.trust_env = False

    def close(self):
        self.session.close()

    def observe(self, url, category, payload, method, kwargs, custom_block_status=None, phase="probe"):
        row = dict.fromkeys(FIELDS)
        row.update(
            category=category,
            name=payload["name"],
            method=method,
            confirmation="unconfirmed",
            elapsed_ms=0,
            body_bytes_sampled=0,
            body_truncated=False,
            phase=phase,
            comparison="not_collected",
            content_type_class="none",
            signals="",
        )
        row["_signals"] = ()
        row["_body"] = ""
        if self.stopped or self.count >= self.max_requests:
            row.update(result="skipped", reason="rate limit stop or request budget exhausted")
            return row
        if self.last_start is not None:
            delay = max(0, self.interval - (time.monotonic() - self.last_start))
            if self.deadline is not None and time.monotonic() + delay >= self.deadline:
                # Waiting out the interval would start this request after the time limit.
                self.timed_out = True
                row.update(result="skipped", reason="time limit reached before request")
                return row
            if self.cancel is not None:
                self.cancel.wait(delay)
            else:
                time.sleep(delay)
        if self.cancel is not None and self.cancel.is_set():
            row.update(result="skipped", reason="cancelled before request")
            return row
        self.session.cookies.clear()
        verb = "POST" if method.startswith("POST") else "GET"
        try:
            # Build the request before counting it: an input that cannot be encoded
            # as HTTP never reaches the network and must not look like a failure.
            self.session.prepare_request(requests.Request(verb, url, **kwargs))
            for key, value in (kwargs.get("headers") or {}).items():
                str(key).encode("latin-1")
                if isinstance(value, str):
                    value.encode("latin-1")
        except (requests.RequestException, UnicodeError, ValueError, TypeError) as exc:
            reason = f"input cannot be sent as HTTP ({type(exc).__name__}); no request sent"
            row.update(result="skipped", reason=reason)
            return row
        self.last_start = time.monotonic()
        self.count += 1
        try:
            with self.session.request(
                verb, url, timeout=self.timeout, stream=True, allow_redirects=False, **kwargs
            ) as response:
                row["status"] = response.status_code
                if response.status_code == 429:
                    self.stopped = True
                headers = {
                    key: response.headers[key]
                    for key in OBSERVED_HEADERS
                    if key in response.headers
                }
                row["content_type_class"] = rules.content_type_class(headers.get("content-type"))
                # Limit decompressed bytes and total body-read duration.
                sample = bytearray()
                for chunk in response.iter_content(chunk_size=4096):
                    sample.extend(chunk[: BODY_LIMIT - len(sample)])
                    if len(sample) >= BODY_LIMIT or time.monotonic() - self.last_start >= self.timeout:
                        row["body_truncated"] = True
                        break
                row["body_bytes_sampled"] = len(sample)
                row["sample_sha256"] = hashlib.sha256(sample).hexdigest()
                body = sample.decode("utf-8", errors="replace")
                row["_body"] = body
                row["result"], row["reason"], signals = rules.classify(
                    response.status_code,
                    body,
                    custom_block_status,
                    headers=headers,
                    probe_value=str(payload.get("value", "")),
                    ruleset=self.ruleset,
                )
                row["_signals"] = signals
                row["signals"] = ";".join(signal.code for signal in signals)
        except (requests.RequestException, UnicodeError, ValueError) as exc:
            # Keep HTTP evidence when headers arrived but body transfer failed.
            if row["status"] is not None:
                row["result"], row["reason"], signals = rules.classify(
                    row["status"], "", custom_block_status, ruleset=self.ruleset
                )
                row["reason"] += f"; body read failed ({type(exc).__name__})"
                row["body_truncated"] = True
                row["_signals"] = signals
                row["signals"] = ";".join(signal.code for signal in signals)
            else:
                signals = transport_signal(exc)
                row.update(result="transport_error", reason=type(exc).__name__)
                row["_signals"] = signals
                row["signals"] = ";".join(signal.code for signal in signals)
        row["elapsed_ms"] = round((time.monotonic() - self.last_start) * 1000)
        return row


def deliveries(category, payload):
    """Yield separate observations; never collapse mixed method outcomes."""
    value = str(payload.get("value", ""))
    for key in ("header_name", "content_type", "method"):
        if key in payload and not isinstance(payload[key], str):
            return
    if payload.get("raw_request") or payload.get("method") not in {None, "path", "cookie", "parameters"}:
        return
    if payload.get("method") == "parameters":
        pairs = payload.get("parameters")
        if not isinstance(pairs, list) or not 1 <= len(pairs) <= 16:
            return
        if not all(
            isinstance(pair, (list, tuple)) and len(pair) == 2 and all(isinstance(item, str) for item in pair)
            for pair in pairs
        ):
            return
        yield "GET+Query", {"params": pairs}
        yield "POST+Form", {"data": pairs}
        return
    if "header_name" in payload:
        header = payload["header_name"]
        # Host/framing overrides would invalidate the scope and transport contract.
        if header.lower() in {"host", "content-length", "transfer-encoding", "connection", "upgrade"}:
            return
        yield "GET+Header", {"headers": {header: value}}
    elif payload.get("content_type") in {"json", "xml"} or category == "xxe":
        content = "xml" if category == "xxe" else payload["content_type"]
        yield (
            "POST+" + content.upper(),
            {"data": value.encode(), "headers": {"Content-Type": "application/" + content}},
        )
    elif payload.get("method") == "cookie":
        yield "GET+Cookie", {"headers": {"Cookie": "session=" + value}}
    else:
        # Path probes use the exact configured endpoint with file=; never change scope.
        param = "file" if category == "path_traversal_lfi" or payload.get("method") == "path" else "q"
        yield "GET+Query", {"params": {param: value}}
        yield "POST+Form", {"data": {param: value}}
        yield "POST+JSON", {"json": {param: value}}


def send_payload(client, url, category, payload, custom_block_status=None):
    attempts = list(deliveries(category, payload))
    if not attempts:
        return [
            {
                **dict.fromkeys(FIELDS),
                "category": category,
                "name": payload["name"],
                "method": "UNSUPPORTED",
                "result": "skipped",
                "confirmation": "unconfirmed",
                "phase": "probe",
                "comparison": "not_collected",
                "reason": "raw, framing or unsupported delivery; no request sent",
            }
        ]
    rows = []
    for method, kwargs in attempts:
        rows.append(client.observe(url, category, payload, method, kwargs, custom_block_status))
        if client.stopped or client.count >= client.max_requests:
            break
    return rows
