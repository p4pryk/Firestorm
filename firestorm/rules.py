"""Declarative observation rules for Firestorm.

Every rule emits *observations*, never confirmations. An HTTP status, a denial
phrase, a reflected marker, a header or a body difference is a signal to inspect,
not proof of a WAF block, an exploit, or application safety. The classifier below
preserves the exact ``(result, reason)`` contract that :func:`engine.detect_blocked`
has always returned, and layers additional, clearly-labeled signals on top.

Design rules:

* No product fingerprinting. Vendor-name detection is purely informational and is
  explicitly *not* treated as a block signal (that is the point of the demo case).
* No attribution. Signals describe what was observed in the response, never who or
  what produced it.
* Order and thresholds are centralized here so the audit surface is one small file.
"""

from __future__ import annotations

import difflib
import json
import math
import re
from dataclasses import dataclass

# Curated denial phrases. These are generic interstitial strings; an application
# can emit the same text, and a probe can be reflected back verbatim. Extend the
# list here rather than scattering string checks through the engine.
DENIAL_PHRASES = (
    "request blocked",
    "the requested url was rejected",
    "access denied by policy",
    "has been blocked",
    "your request looks automated",
)

# Vendor strings are recorded for teaching purposes only (a vendor name in a body
# is not a block). They never influence the result classification.
VENDOR_HINTS = (
    "cloudflare",
    "akamai",
    "imperva",
    "incapsula",
    "mod_security",
    "modsecurity",
    "f5",
    "big-ip",
    "sucuri",
    "barracuda",
    "fortiweb",
)

# Body similarity (vs the neutral control) below this ratio is flagged as a
# divergence signal. SequenceMatcher ratio is in [0, 1]; 1.0 is identical.
DIVERGENCE_RATIO = 0.90
# Cap bytes fed to the similarity comparison so pathological bodies cannot stall
# the run. The engine already samples at most 64 KiB; this is a second bound.
SIMILARITY_BYTES = 8192
# Latency outlier: a probe that takes markedly longer than its control. Both
# conditions must hold so sub-millisecond noise never trips the flag.
LATENCY_FACTOR = 3.0
LATENCY_FLOOR_MS = 300

# When a control is sampled more than once, its own run-to-run similarity is the
# noise floor. A probe must fall this far below that floor to count as divergent.
STABILITY_MARGIN = 0.05

_TOKEN = re.compile(r"[A-Za-z0-9]{6,}")
# Whole words only: "f5" must not match a colour such as #f5f5f5.
_VENDOR = re.compile(r"(?<![a-z0-9])(?:" + "|".join(re.escape(hint) for hint in VENDOR_HINTS) + r")(?![a-z0-9])")


@dataclass(frozen=True)
class RuleSet:
    """Operator-tunable phrases and thresholds. Defaults match the constants above."""

    denial_phrases: tuple = DENIAL_PHRASES
    divergence_ratio: float = DIVERGENCE_RATIO
    latency_factor: float = LATENCY_FACTOR
    latency_floor_ms: float = LATENCY_FLOOR_MS
    # ((name, (phrase, ...)), ...): operator-named phrases reported as watch_<name>.
    watch: tuple = ()


DEFAULT_RULES = RuleSet()
_RULE_KEYS = {
    "denial_phrases",
    "replace_denial_phrases",
    "divergence_ratio",
    "latency_factor",
    "latency_floor_ms",
    "watch_phrases",
}
_WATCH_NAME = re.compile(r"[a-z][a-z0-9_]{1,23}")


def _watch(data):
    """Named phrase lists. They add a signal and never change a row's result."""
    groups = data.get("watch_phrases", {})
    if not isinstance(groups, dict) or len(groups) > 10:
        raise ValueError("rules: watch_phrases must be an object with at most 10 names")
    watch = []
    for name, phrases in groups.items():
        if not _WATCH_NAME.fullmatch(str(name)):
            raise ValueError("rules: a watch name is 2-24 characters of a-z, 0-9 and _, starting with a letter")
        if (
            not isinstance(phrases, list)
            or not 1 <= len(phrases) <= 20
            or not all(isinstance(item, str) and 4 <= len(item.strip()) <= 200 for item in phrases)
        ):
            raise ValueError(f"rules: watch_phrases.{name} must be 1-20 strings of 4-200 characters")
        watch.append((name, tuple(dict.fromkeys(item.strip().lower() for item in phrases))))
    return tuple(watch)


def load_json(handle, what):
    """Parse an operator-supplied JSON file; absurd nesting is an input error, not a crash."""
    try:
        return json.load(handle)
    except RecursionError as exc:
        raise ValueError(f"{what}: JSON is nested too deeply") from exc
    except json.JSONDecodeError as exc:
        raise ValueError(f"{what}: invalid JSON: {exc}") from exc


def _number(data, key, default, low, high):
    value = data.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f"rules: {key} must be a finite number")
    if not low <= value <= high:
        raise ValueError(f"rules: {key} must be between {low} and {high}")
    return value


def load_ruleset(path):
    """Read a JSON rules file. Unknown keys and out-of-range values are rejected.

    Custom phrases extend the built-in list unless ``replace_denial_phrases`` is
    true. A phrase is still only a signal: it never confirms a block.
    """
    with open(path, encoding="utf-8") as handle:
        data = load_json(handle, "rules")
    if not isinstance(data, dict):
        raise ValueError("rules: expected a JSON object")
    unknown = set(data) - _RULE_KEYS
    if unknown:
        raise ValueError("rules: unknown key " + ", ".join(sorted(unknown)))
    phrases = data.get("denial_phrases", [])
    if (
        not isinstance(phrases, list)
        or len(phrases) > 50
        or not all(isinstance(item, str) and 4 <= len(item.strip()) <= 200 for item in phrases)
    ):
        raise ValueError("rules: denial_phrases must be up to 50 strings of 4-200 characters")
    replace = data.get("replace_denial_phrases", False)
    if not isinstance(replace, bool):
        raise ValueError("rules: replace_denial_phrases must be true or false")
    custom = tuple(item.strip().lower() for item in phrases)
    merged = custom if replace else tuple(dict.fromkeys(DENIAL_PHRASES + custom))
    return RuleSet(
        denial_phrases=merged,
        divergence_ratio=_number(data, "divergence_ratio", DIVERGENCE_RATIO, 0.01, 1),
        latency_factor=_number(data, "latency_factor", LATENCY_FACTOR, 1, 100),
        latency_floor_ms=_number(data, "latency_floor_ms", LATENCY_FLOOR_MS, 0, 600000),
        watch=_watch(data),
    )


@dataclass(frozen=True)
class Signal:
    """One observation. ``code`` is stable for CSV; ``label`` is for humans."""

    code: str
    label: str
    detail: str = ""


# Human labels and short glyphs for every signal code the engine can emit.
SIGNAL_LABELS = {
    "rate_limit": "rate limited",
    "server_error": "server error",
    "redirect": "redirect",
    "configured_status": "configured status",
    "denial_phrase": "denial phrase",
    "auth_challenge": "auth challenge",
    "retry_after": "retry-after",
    "reflected": "reflected",
    "vendor_string": "vendor string",
    "status_shift": "status shift",
    "content_type_shift": "content-type shift",
    "body_divergence": "divergence",
    "latency_outlier": "latency outlier",
    "inconsistent": "inconsistent",
    "attempt_error": "repeat failed",
    "cache_hit": "served from cache",
    "timeout": "timeout",
    "connection_reset": "connection closed",
    "connection_failed": "connection failed",
    "tls_error": "tls error",
}


def signal_label(code):
    """Human label for a signal code, including operator-named ``watch_`` signals."""
    if code in SIGNAL_LABELS:
        return SIGNAL_LABELS[code]
    return "watch: " + code[6:].replace("_", " ") if code.startswith("watch_") else code


def signal_reference(ruleset=None):
    """``(code, label, meaning)`` for every signal, with the thresholds in effect."""
    rules = ruleset or DEFAULT_RULES
    floor, factor = rules.latency_floor_ms, rules.latency_factor
    meanings = {
        "denial_phrase": f"One of {len(rules.denial_phrases)} denial phrases is in the sampled body. "
        "Application text or a reflected probe can match too.",
        "configured_status": "The status is one you passed to --block-status. 429, 3xx and 5xx "
        "keep their own result even when configured.",
        "reflected": "The probe's longest marker token (6+ characters) is in the sampled body.",
        "auth_challenge": "HTTP 401/403/406, or a WWW-Authenticate header.",
        "retry_after": "A Retry-After header is present.",
        "rate_limit": "HTTP 429. The run stops; the source is unknown.",
        "redirect": "HTTP 3xx. Never followed.",
        "server_error": "HTTP 5xx from the server or an intermediary.",
        "status_shift": "The HTTP status differs from the neutral control's.",
        "content_type_shift": "The content-type family differs from the neutral control's.",
        "body_divergence": f"Body similarity to the control is below {rules.divergence_ratio:.2f} "
        f"(or below the control's own stability minus {STABILITY_MARGIN:.2f}).",
        "latency_outlier": f"At least {floor:g} ms and at least {factor:g}x the control's time.",
        "inconsistent": "With --repeat: the same delivery did not get the same status and body sample "
        "every time. Rate limiting, caching, load balancing or a stateful filter can all cause it.",
        "attempt_error": "With --repeat: a later attempt ended in a transport error, a server error or "
        "a 429 although the first did not. The run exits 1, as for any such error.",
        "vendor_string": "A vendor name is in the body. Informational only; never a block signal.",
        "cache_hit": "The response has an Age header above zero. A cached copy may not reflect "
        "this request, so its comparison is weaker.",
        "timeout": "No HTTP headers within the timeout. A drop, a slow server or the network.",
        "connection_reset": "The connection was closed or reset before HTTP headers arrived.",
        "connection_failed": "The connection could not be established.",
        "tls_error": "The TLS handshake or certificate verification failed.",
    }
    reference = [(code, label, meanings[code]) for code, label in SIGNAL_LABELS.items()]
    for name, phrases in rules.watch:
        meaning = (
            f"One of {len(phrases)} phrases you listed under watch_phrases.{name} is in the sampled "
            "body. Informational: it never changes a result, and a reflected probe can match too."
        )
        reference.append((f"watch_{name}", signal_label(f"watch_{name}"), meaning))
    return reference


def content_type_class(content_type: str | None) -> str:
    """Coarse, vendor-free family of a Content-Type header."""
    value = (content_type or "").split(";", 1)[0].strip().lower()
    if not value:
        return "none"
    if value == "application/json" or value.endswith("+json"):
        return "json"
    if value in {"application/xml", "text/xml"} or value.endswith("+xml"):
        return "xml"
    if value == "text/html":
        return "html"
    if value.startswith("text/"):
        return "text"
    return "other"


def reflection_token(value: str) -> str | None:
    """Longest alphanumeric run worth searching for as an echo (>= 6 chars)."""
    tokens = _TOKEN.findall(value or "")
    return max(tokens, key=len) if tokens else None


def classify(status_code, body, custom_block_status=None, *, headers=None, probe_value=None, ruleset=None):
    """Return ``(result, reason, signals)``.

    ``result`` and ``reason`` are byte-for-byte compatible with the historical
    :func:`engine.detect_blocked` output. ``signals`` is a tuple of :class:`Signal`
    observations, all unconfirmed, suitable for display and CSV export.
    """
    headers = headers or {}
    phrases = (ruleset or DEFAULT_RULES).denial_phrases
    body = body or ""
    lowered = body.lower()
    custom = custom_block_status or set()
    signals: list[Signal] = []

    # --- primary result (unchanged contract) -------------------------------
    if status_code == 429:
        result, reason = "rate_limited", "HTTP 429; source unknown; run stopped"
        signals.append(Signal("rate_limit", SIGNAL_LABELS["rate_limit"], "HTTP 429"))
    elif 500 <= (status_code or 0) <= 599:
        result = "server_error"
        reason = f"HTTP {status_code}; server or intermediary error"
        signals.append(Signal("server_error", SIGNAL_LABELS["server_error"], f"HTTP {status_code}"))
    elif 300 <= (status_code or 0) <= 399:
        result = "redirect"
        reason = f"HTTP {status_code}; redirect not followed"
        detail = "Location present" if headers.get("location") else f"HTTP {status_code}"
        signals.append(Signal("redirect", SIGNAL_LABELS["redirect"], detail))
    elif status_code in custom:
        result = "block_signal"
        reason = f"configured HTTP {status_code}; WAF attribution unconfirmed"
        signals.append(Signal("configured_status", SIGNAL_LABELS["configured_status"], f"HTTP {status_code}"))
    elif any(phrase in lowered for phrase in phrases):
        result = "block_signal"
        reason = "denial phrase in response; may be application text or reflection"
        hit = next(phrase for phrase in phrases if phrase in lowered)
        signals.append(Signal("denial_phrase", SIGNAL_LABELS["denial_phrase"], repr(hit)))
    elif status_code in {401, 403, 406}:
        result = "ambiguous"
        reason = f"HTTP {status_code}; authentication, application or filtering possible"
    elif 200 <= (status_code or 0) <= 299:
        result = "no_block_signal"
        reason = f"HTTP {status_code}; processing and exploit success unknown"
    else:
        result = "ambiguous"
        reason = f"HTTP {status_code}; insufficient attribution evidence"

    # --- additive, non-attributive signals ---------------------------------
    if status_code in {401, 403, 406} or headers.get("www-authenticate"):
        detail = "WWW-Authenticate header" if headers.get("www-authenticate") else f"HTTP {status_code}"
        signals.append(Signal("auth_challenge", SIGNAL_LABELS["auth_challenge"], detail))
    age = str(headers.get("age", "")).strip()
    if age.isdigit() and int(age) > 0:
        signals.append(Signal("cache_hit", SIGNAL_LABELS["cache_hit"], f"Age {int(age)}"))
    if headers.get("retry-after"):
        signals.append(Signal("retry_after", SIGNAL_LABELS["retry_after"], "Retry-After header"))

    token = reflection_token(probe_value or "")
    if token and token.lower() in lowered:
        signals.append(Signal("reflected", SIGNAL_LABELS["reflected"], f"echoed {token!r}"))

    for name, watched in (ruleset or DEFAULT_RULES).watch:
        hit = next((phrase for phrase in watched if phrase in lowered), None)
        if hit:
            signals.append(Signal(f"watch_{name}", signal_label(f"watch_{name}"), repr(hit)))

    vendor = _VENDOR.search(lowered)
    if vendor:
        detail = f"{vendor.group(0)!r} (not a block)"
        signals.append(Signal("vendor_string", SIGNAL_LABELS["vendor_string"], detail))

    return result, reason, tuple(signals)


def body_similarity(a: str, b: str) -> float:
    """Bounded SequenceMatcher ratio in [0, 1] between two body samples."""
    if not a and not b:
        return 1.0
    return difflib.SequenceMatcher(None, a[:SIMILARITY_BYTES], b[:SIMILARITY_BYTES]).ratio()


def divergence_threshold(ruleset=None, stability=None):
    """Similarity below this is divergent. A noisy control lowers the bar."""
    threshold = (ruleset or DEFAULT_RULES).divergence_ratio
    if stability is not None:
        threshold = min(threshold, max(0.0, stability - STABILITY_MARGIN))
    return threshold


def comparison_signals(row, baseline, *, body=None, baseline_body=None, ruleset=None, stability=None):
    """Signals that need the neutral control for context.

    Returns ``(similarity, signals)``. ``similarity`` is ``None`` when it cannot be
    computed (no control, truncated or missing samples). ``stability`` is the
    control's own run-to-run similarity when it was sampled more than once.
    """
    ruleset = ruleset or DEFAULT_RULES
    signals: list[Signal] = []
    similarity = None
    if baseline is None or baseline.get("result") != "no_block_signal" or baseline.get("_unstable"):
        return similarity, tuple(signals)

    if row.get("status") is not None and baseline.get("status") not in (None, row["status"]):
        detail = f"{baseline['status']} -> {row['status']}"
        signals.append(Signal("status_shift", SIGNAL_LABELS["status_shift"], detail))

    probe_ct = row.get("content_type_class")
    base_ct = baseline.get("content_type_class")
    if probe_ct and base_ct and probe_ct != base_ct and probe_ct != "none":
        signals.append(
            Signal("content_type_shift", SIGNAL_LABELS["content_type_shift"], f"{base_ct} -> {probe_ct}")
        )

    if (
        body is not None
        and baseline_body is not None
        and not row.get("body_truncated")
        and not baseline.get("body_truncated")
        and row.get("status") is not None
    ):
        similarity = round(body_similarity(body, baseline_body), 3)
        threshold = divergence_threshold(ruleset, stability)
        if similarity < threshold:
            signals.append(
                Signal(
                    "body_divergence",
                    SIGNAL_LABELS["body_divergence"],
                    f"ratio {similarity:.2f} < {threshold:.2f}",
                )
            )

    probe_ms, base_ms = row.get("elapsed_ms"), baseline.get("elapsed_ms")
    if (
        probe_ms
        and base_ms
        and probe_ms >= ruleset.latency_floor_ms
        and probe_ms >= ruleset.latency_factor * base_ms
    ):
        signals.append(
            Signal("latency_outlier", SIGNAL_LABELS["latency_outlier"], f"{probe_ms}ms vs {base_ms}ms")
        )

    return similarity, tuple(signals)
