from __future__ import annotations

import base64
import html
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import textwrap
from collections import OrderedDict
from datetime import datetime
from functools import lru_cache

from typing import Any

import logging
from collections import OrderedDict
import threading


from flask import (
    Flask,
    Markup,
    Response,
    abort,
    jsonify,
    render_template,
    request,
    url_for,
)

app = Flask(__name__)
logger = logging.getLogger(__name__)


LOCAL_MODEL_ID = os.environ.get("APP_LOCAL_MODEL_ID", "microsoft/CodeGPT-small-py")
LOCAL_MODEL_MAX_INPUT_TOKENS = int(os.environ.get("APP_LOCAL_MODEL_MAX_INPUT_TOKENS", "768"))
LOCAL_MODEL_MAX_NEW_TOKENS = int(os.environ.get("APP_LOCAL_MODEL_MAX_NEW_TOKENS", "512"))
LOCAL_MODEL_LOCAL_ONLY = os.environ.get("APP_LOCAL_MODEL_LOCAL_ONLY", "1") == "1"
PREVIEW_CACHE_LIMIT = int(os.environ.get("APP_PREVIEW_CACHE_LIMIT", "16"))
PDF_CACHE_LIMIT = int(os.environ.get("APP_PDF_CACHE_LIMIT", "8"))
SANDBOX_CSP = (
    "default-src 'none'; "
    "style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; "
    "img-src data:; "
    "font-src data:; "
    "frame-src 'self'; "
    "child-src 'self'; "
    "frame-ancestors 'self'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "connect-src 'none'; "
    "object-src 'none'"
)
SANDBOX_PREVIEW_CSP = (
    "default-src 'none'; "
    "base-uri 'none'; "
    "form-action 'none'; "
    "frame-ancestors 'none'; "
    "connect-src 'none'; "
    "img-src data: blob:; "
    "font-src data:; "
    "media-src data:; "
    "style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; "
    "worker-src 'none'; "
    "child-src 'none'; "
    "object-src 'none'; "
    "manifest-src 'none'"
)
SANDBOX_PREVIEW_CSP_META = (
    "<meta http-equiv=\"Content-Security-Policy\" content=\""
    + SANDBOX_PREVIEW_CSP
    + "\">"
)
SANDBOX_PREVIEW_REFERRER_META = (
    "<meta http-equiv=\"Referrer-Policy\" content=\"no-referrer\">"
)


PYTHON_FENCE_RE = re.compile(r"```(?:python|py)[^\n]*\n(.*?)```", re.IGNORECASE | re.DOTALL)
PYTHON_SNIPPET_LIMIT = 3
PYTHON_SNIPPET_MAX_LENGTH = 8000
SANDBOX_TIMEOUT_SECONDS = 5
SANDBOX_OUTPUT_LIMIT = 4000
SEMGREP_TIMEOUT_SECONDS = 8
SEMGREP_CONFIG_PATH = os.path.join(os.path.dirname(__file__), "semgrep", "ci.yml")

SANDBOX_BOOTSTRAP = textwrap.dedent(
    """
    import base64
    import builtins
    import os
    import sys

    CODE = os.environ.get("APP_SANDBOX_CODE", "")

    try:
        import resource  # type: ignore
    except Exception:  # pragma: no cover - optional dependency
        resource = None

    try:
        import signal  # type: ignore
    except Exception:  # pragma: no cover - optional dependency
        signal = None

    def limit_resources():
        if not resource:
            return
        try:
            resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
            resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024, 256 * 1024 * 1024))
            resource.setrlimit(resource.RLIMIT_DATA, (256 * 1024 * 1024, 256 * 1024 * 1024))
            resource.setrlimit(resource.RLIMIT_STACK, (64 * 1024 * 1024, 64 * 1024 * 1024))
            resource.setrlimit(resource.RLIMIT_FSIZE, (1024 * 1024, 1024 * 1024))
            resource.setrlimit(resource.RLIMIT_NOFILE, (16, 16))
        except Exception:
            pass

    def guard_import(*args, **kwargs):  # pragma: no cover - defensive
        raise ImportError("Importing modules is disabled in the sandbox.")

    def configure_builtins():
        allowed = {}
        for name in dir(builtins):
            if name.startswith("__"):
                continue
            allowed[name] = getattr(builtins, name)
        for blocked in (
            "open",
            "exec",
            "eval",
            "compile",
            "globals",
            "locals",
            "vars",
            "help",
            "dir",
            "input",
            "quit",
            "exit",
        ):
            allowed.pop(blocked, None)
        allowed["print"] = getattr(builtins, "print")
        allowed["__build_class__"] = getattr(builtins, "__build_class__")
        allowed["__import__"] = guard_import
        return allowed

    def handle_timeout(signum, frame):  # pragma: no cover - signal path
        raise TimeoutError("Sandbox execution timed out")

    def main():
        limit_resources()
        if signal:
            signal.signal(signal.SIGALRM, handle_timeout)
            signal.alarm(2)
        decoded = base64.b64decode(CODE.encode("utf-8")).decode("utf-8", "replace")
        namespace = {"__builtins__": configure_builtins(), "__name__": "__main__"}
        exec(decoded, namespace, namespace)

    if __name__ == "__main__":
        try:
            main()
        except TimeoutError as exc:
            sys.stderr.write(str(exc))
            sys.exit(124)
        except SystemExit as exc:
            raise exc
        except Exception as error:  # pragma: no cover - defensive
            sys.stderr.write(f"{error.__class__.__name__}: {error}")
            sys.exit(1)
    """
)


_preview_cache: OrderedDict[str, str] = OrderedDict()
_pdf_cache: OrderedDict[str, bytes] = OrderedDict()
_cache_lock = threading.RLock()

VALIDATION_MODES = {"guided", "comprehensive"}

MODE_LABELS = {
    "secure": "Secure",
    "vulnerable": "Intentionally vulnerable",
}

SOURCE_LABELS = {
    "local_model": "Local model",
    "local_stub": "Deterministic stub",
}

VALIDATION_MODE_LABELS = {
    "none": "Not requested",
    "guided": "Guided",
    "comprehensive": "Comprehensive",
}


def _normalise_validation_mode(mode: str | None) -> str:
    """Normalise the validation mode string to a supported identifier."""

    if mode is None:
        return "none"

    normalised_mode = mode.strip().lower()
    if not normalised_mode:
        return "none"

    if normalised_mode in VALIDATION_MODES or normalised_mode == "none":
        return normalised_mode

    # Fall back to guided validation for unrecognised options.
    return "guided"


class MetricsStore:
    """Collect in-memory metrics for dashboard visualisation."""

    def __init__(
        self,
        *,
        latency_window: int = 512,
        event_limit: int = 200,
        timeline_limit: int = 180,
    ) -> None:
        self._lock = threading.Lock()
        self._total_requests = 0
        self._mode_counts: Counter[str] = Counter()
        self._blocked_requests = 0
        self._block_reasons: Counter[str] = Counter()
        self._latencies: deque[float] = deque(maxlen=latency_window)
        self._events: deque[dict[str, object]] = deque(maxlen=event_limit)
        self._timeline: OrderedDict[datetime, dict[str, int]] = OrderedDict()
        self._timeline_limit = timeline_limit
        self._validation_modes: Counter[str] = Counter()
        self._source_counts: Counter[str] = Counter()
        self._successful_requests = 0
        self._last_updated: str | None = None

    @staticmethod
    def _percentile(values: list[float], fraction: float) -> float | None:
        if not values:
            return None

        ordered = sorted(values)
        if len(ordered) == 1:
            return ordered[0]

        index = (len(ordered) - 1) * fraction
        lower = math.floor(index)
        upper = math.ceil(index)
        if lower == upper:
            return ordered[int(index)]

        lower_value = ordered[lower]
        upper_value = ordered[upper]
        return lower_value * (upper - index) + upper_value * (index - lower)

    @staticmethod
    def _format_reason(reason: str | None) -> str:
        if not reason:
            return "Unspecified"
        cleaned = reason.replace("_", " ").strip()
        if not cleaned:
            return "Unspecified"
        return cleaned.capitalize()

    @staticmethod
    def _format_validation_label(mode: str) -> str:
        return VALIDATION_MODE_LABELS.get(mode, mode.capitalize() or "Unknown")

    @staticmethod
    def _format_mode_label(key: str) -> str:
        return MODE_LABELS.get(key, key.capitalize() or "Unknown")

    @staticmethod
    def _format_source_label(source: str | None) -> str:
        if not source:
            return "Unknown source"
        return SOURCE_LABELS.get(source, source.replace("_", " ").title())

    def _trim_timeline(self) -> None:
        while len(self._timeline) > self._timeline_limit:
            self._timeline.popitem(last=False)

    def record_request(
        self,
        *,
        secure: bool,
        blocked: bool,
        latency_ms: float | None,
        status_code: int,
        source: str | None,
        block_reason: str | None,
        validation_mode: str,
    ) -> None:
        """Record a generation request and update aggregate counters."""

        now = datetime.utcnow().replace(microsecond=0)
        timestamp_iso = now.isoformat() + "Z"
        mode_key = "secure" if secure else "vulnerable"
        validation_key = validation_mode or "none"

        with self._lock:
            self._total_requests += 1
            self._mode_counts[mode_key] += 1

            if blocked:
                reason_key = block_reason or "unspecified"
                self._blocked_requests += 1
                self._block_reasons[reason_key] += 1
            else:
                reason_key = block_reason or ""

            if validation_key:
                self._validation_modes[validation_key] += 1

            if latency_ms is not None:
                self._latencies.append(latency_ms)

            if source:
                self._source_counts[source] += 1

            if 200 <= status_code < 400:
                self._successful_requests += 1

            event: dict[str, object] = {
                "timestamp": timestamp_iso,
                "secure": secure,
                "blocked": blocked,
                "block_reason": reason_key,
                "latency_ms": latency_ms,
                "status_code": status_code,
                "source": source,
                "validation_mode": validation_key,
            }

            description_parts = []
            details_parts = []

            if blocked:
                reason_label = self._format_reason(reason_key)
                description_parts.append(
                    f"Blocked {'secure' if secure else 'vulnerable'} generation ({reason_label})."
                )
                severity = "high" if status_code >= 500 else "medium"
                if reason_label:
                    details_parts.append(f"Reason: {reason_label}")
                if latency_ms is not None:
                    details_parts.append(f"Latency: {int(round(latency_ms))} ms")
            else:
                mode_label = self._format_mode_label(mode_key)
                source_label = self._format_source_label(source)
                if latency_ms is not None:
                    description_parts.append(
                        f"{mode_label} generation completed in {int(round(latency_ms))} ms via {source_label.lower()}."
                    )
                    details_parts.append(f"Latency: {int(round(latency_ms))} ms")
                else:
                    description_parts.append(
                        f"{mode_label} generation completed via {source_label.lower()}."
                    )
                severity = "info"
                if latency_ms and latency_ms > 1200:
                    severity = "medium"

            if validation_key and validation_key != "none":
                details_parts.append(
                    f"Validation: {self._format_validation_label(validation_key)}"
                )

            details_parts.append(self._format_source_label(source))

            event["description"] = " ".join(description_parts) or "Generation activity recorded."
            event["severity"] = severity
            if not reason_key:
                event["block_reason"] = None
            if details_parts:
                event["details"] = " • ".join(details_parts)

            self._events.appendleft(event)

            bucket_key = now.replace(second=0, microsecond=0)
            bucket = self._timeline.get(bucket_key)
            if bucket is None:
                bucket = {"requests": 0, "secure": 0, "blocked": 0}
                self._timeline[bucket_key] = bucket
                self._trim_timeline()

            bucket["requests"] += 1
            if secure:
                bucket["secure"] += 1
            if blocked:
                bucket["blocked"] += 1

            self._last_updated = timestamp_iso

    def dashboard(self) -> dict[str, object]:
        """Return a metrics snapshot tailored for the dashboard API."""

        with self._lock:
            total_requests = self._total_requests
            secure_count = self._mode_counts.get("secure", 0)
            blocked_count = self._blocked_requests
            latencies = list(self._latencies)
            events = list(self._events)
            block_reasons = self._block_reasons.copy()
            mode_counts = self._mode_counts.copy()
            validation_modes = self._validation_modes.copy()
            timeline = list(self._timeline.items())
            source_counts = self._source_counts.copy()
            successful = self._successful_requests
            last_updated = self._last_updated or (
                datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
            )

        timeline_series = [
            {
                "timestamp": minute.replace(microsecond=0).isoformat() + "Z",
                "requests": bucket["requests"],
                "secure": bucket["secure"],
                "blocked": bucket["blocked"],
            }
            for minute, bucket in timeline
        ]

        latency_sample = len(latencies)
        p50 = self._percentile(latencies, 0.5)
        p95 = self._percentile(latencies, 0.95)
        average = sum(latencies) / latency_sample if latency_sample else None

        mode_split = []
        for key, count in mode_counts.items():
            percentage = (count / total_requests) if total_requests else 0.0
            mode_split.append(
                {
                    "key": key,
                    "label": self._format_mode_label(key),
                    "count": count,
                    "percentage": percentage,
                }
            )
        mode_split.sort(key=lambda entry: entry["count"], reverse=True)

        block_reason_list = []
        for reason, count in block_reasons.items():
            percentage = (count / blocked_count) if blocked_count else 0.0
            block_reason_list.append(
                {
                    "reason": reason,
                    "label": self._format_reason(reason),
                    "count": count,
                    "percentage": percentage,
                }
            )
        block_reason_list.sort(key=lambda entry: entry["count"], reverse=True)

        validation_total = sum(validation_modes.values())
        validation_list = []
        for mode, count in validation_modes.items():
            percentage = (count / validation_total) if validation_total else 0.0
            validation_list.append(
                {
                    "mode": mode,
                    "label": self._format_validation_label(mode),
                    "count": count,
                    "percentage": percentage,
                }
            )
        validation_list.sort(key=lambda entry: entry["count"], reverse=True)

        insights: list[str] = []
        if total_requests:
            secure_percentage = (secure_count / total_requests) * 100
            insights.append(
                f"Secure mode selected for {secure_percentage:.1f}% of {total_requests} generations."
            )
            if blocked_count:
                top_reason = max(block_reasons.items(), key=lambda item: item[1])
                insights.append(
                    f"{blocked_count} generation(s) blocked, mainly due to {self._format_reason(top_reason[0]).lower()}."
                )
            else:
                insights.append("No generations have been blocked so far.")
        else:
            insights.append("Trigger your first generation to populate the dashboard.")

        if latency_sample:
            window = min(latency_sample, 20)
            recent_average = sum(latencies[-window:]) / window
            insights.append(
                f"Average latency across the last {window} runs is {recent_average:.0f} ms."
            )

        if source_counts:
            dominant_source = max(source_counts.items(), key=lambda item: item[1])
            source_label = self._format_source_label(dominant_source[0])
            insights.append(
                f"{source_label} handled {dominant_source[1]} recent generation(s)."
            )

        if validation_total:
            dominant_validation = max(validation_modes.items(), key=lambda item: item[1])
            validation_label = self._format_validation_label(dominant_validation[0])
            insights.append(
                f"Validation mode '{validation_label}' requested {dominant_validation[1]} time(s)."
            )

        insights = insights[:4]

        uptime_percentage = (
            (successful / total_requests) * 100 if total_requests else None
        )

        return {
            "totals": {
                "requests": total_requests,
                "secured": secure_count,
                "blocked": blocked_count,
            },
            "rates": {
                "secure_percentage": (secure_count / total_requests)
                if total_requests
                else 0.0,
                "block_rate": (blocked_count / total_requests)
                if total_requests
                else 0.0,
            },
            "latency": {
                "p50_ms": p50,
                "p95_ms": p95,
                "average_ms": average,
                "sample_size": latency_sample,
            },
            "updated_at": last_updated,
            "uptime_percentage": uptime_percentage,
            "recent_events": events[:20],
            "insights": insights or ["No insights available yet."],
            "mode_split": mode_split,
            "block_reasons": block_reason_list,
            "validation_modes": validation_list,
            "timeseries": {"per_minute": timeline_series[-360:]},
        }


metrics_store = MetricsStore()


def _trim_output(value: str, limit: int) -> str:
    """Return a shortened variant of sandbox output when necessary."""

    if not value:
        return ""

    if len(value) <= limit:
        return value

    trimmed = value[:limit].rstrip()
    return trimmed + "\n... output truncated ..."


def _summarise_snippet(snippet: str) -> str:
    """Return a short human-readable descriptor for a Python snippet."""

    for line in snippet.splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:120]
    return "Python snippet"


def _extract_python_snippets(content: str) -> list[dict[str, Any]]:
    """Locate Python code blocks within a model response."""

    if not content:
        return []

    snippets: list[dict[str, Any]] = []

    for match_index, match in enumerate(PYTHON_FENCE_RE.finditer(content), start=1):
        snippet = match.group(1).strip()
        if not snippet:
            continue

        truncated = False
        if len(snippet) > PYTHON_SNIPPET_MAX_LENGTH:
            snippet = (
                snippet[:PYTHON_SNIPPET_MAX_LENGTH].rstrip()
                + "\n# ... truncated for sandbox execution ..."
            )
            truncated = True

        snippets.append(
            {
                "id": f"python-snippet-{match_index}",
                "code": snippet,
                "headline": _summarise_snippet(snippet),
                "truncated": truncated,
            }
        )

        if len(snippets) >= PYTHON_SNIPPET_LIMIT:
            break

    return snippets


def _run_python_sandbox(snippet: dict[str, Any]) -> dict[str, Any]:
    """Execute a Python snippet inside the restricted sandbox."""

    code = snippet.get("code", "")
    if not code:
        return {
            "snippet_id": snippet.get("id"),
            "error": "Snippet was empty after parsing.",
            "stdout": "",
            "stderr": "",
            "exit_code": None,
        }

    encoded = base64.b64encode(code.encode("utf-8")).decode("ascii")
    env = {
        "APP_SANDBOX_CODE": encoded,
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUNBUFFERED": "1",
        "LC_ALL": "C.UTF-8",
    }
    if sys.executable:
        env["PATH"] = os.path.dirname(sys.executable)

    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            result = subprocess.run(
                [sys.executable or "python3", "-I", "-c", SANDBOX_BOOTSTRAP],
                input="",
                text=True,
                capture_output=True,
                timeout=SANDBOX_TIMEOUT_SECONDS,
                cwd=tmpdir,
                env=env,
            )
    except subprocess.TimeoutExpired:
        return {
            "snippet_id": snippet.get("id"),
            "stdout": "",
            "stderr": "Sandbox execution exceeded time limit.",
            "exit_code": None,
            "timeout": True,
        }
    except FileNotFoundError:
        return {
            "snippet_id": snippet.get("id"),
            "stdout": "",
            "stderr": "Python interpreter unavailable for sandbox execution.",
            "exit_code": None,
            "error": "python-not-found",
        }

    stdout = _trim_output(result.stdout, SANDBOX_OUTPUT_LIMIT)
    stderr = _trim_output(result.stderr, SANDBOX_OUTPUT_LIMIT)

    payload = {
        "snippet_id": snippet.get("id"),
        "stdout": stdout,
        "stderr": stderr,
        "exit_code": result.returncode,
        "timeout": False,
    }

    if result.returncode == 124:
        payload["timeout"] = True
        payload["error"] = "Sandbox execution timed out."
    elif result.returncode not in (0, 124):
        payload["error"] = "Sandbox execution completed with a non-zero exit code."

    if snippet.get("truncated"):
        payload["note"] = "Snippet truncated before execution."

    return payload


def _run_semgrep_analysis(snippets: list[dict[str, Any]]) -> dict[str, Any]:
    """Run Semgrep against collected Python snippets when possible."""

    if not snippets:
        return {"status": "absent", "issues": []}

    semgrep_binary = shutil.which("semgrep")
    if not semgrep_binary:
        return {
            "status": "unavailable",
            "issues": [],
            "error": "Semgrep executable not found in PATH.",
        }

    if not os.path.exists(SEMGREP_CONFIG_PATH):
        return {
            "status": "error",
            "issues": [],
            "error": "Semgrep configuration file is missing.",
        }

    with tempfile.TemporaryDirectory() as tmpdir:
        for snippet in snippets:
            identifier = snippet.get("id", "snippet").replace("/", "_")
            file_path = os.path.join(tmpdir, f"{identifier}.py")
            with open(file_path, "w", encoding="utf-8") as handle:
                handle.write(snippet.get("code", ""))

        try:
            result = subprocess.run(
                [
                    semgrep_binary,
                    "--config",
                    SEMGREP_CONFIG_PATH,
                    "--json",
                    "--disable-version-check",
                    tmpdir,
                ],
                capture_output=True,
                text=True,
                timeout=SEMGREP_TIMEOUT_SECONDS,
                check=False,
                env={"SEMGREP_FORCE_COLOR": "0"},
            )
        except subprocess.TimeoutExpired:
            return {
                "status": "timeout",
                "issues": [],
                "error": "Semgrep analysis timed out.",
            }

    stderr = result.stderr.strip()

    if result.returncode not in (0, 1):
        return {
            "status": "error",
            "issues": [],
            "error": stderr or "Semgrep execution failed.",
        }

    try:
        payload = json.loads(result.stdout or "{}")
    except json.JSONDecodeError:
        return {
            "status": "error",
            "issues": [],
            "error": "Unable to parse Semgrep output.",
            "details": _trim_output(result.stdout, 2000),
        }

    issues: list[dict[str, Any]] = []
    for finding in payload.get("results", []):
        path_info = finding.get("path")
        if isinstance(path_info, dict):
            path_value = path_info.get("path")
        else:
            path_value = path_info
        extra = finding.get("extra") or {}
        issues.append(
            {
                "check_id": finding.get("check_id"),
                "message": extra.get("message"),
                "severity": (extra.get("severity") or "").upper(),
                "path": path_value,
                "start_line": (finding.get("start") or {}).get("line"),
                "end_line": (finding.get("end") or {}).get("line"),
            }
        )

    tool_errors = payload.get("errors", [])

    response: dict[str, Any] = {
        "status": "ok",
        "issues": issues,
    }

    if stderr:
        response["stderr"] = _trim_output(stderr, 2000)

    if tool_errors:
        response["tool_errors"] = tool_errors

    return response


def _analyse_python_artifacts(content: str) -> dict[str, Any] | None:
    """Collect sandbox and linting data for Python code produced by the model."""

    snippets = _extract_python_snippets(content)
    if not snippets:
        return None

    sandbox_results = [_run_python_sandbox(snippet) for snippet in snippets]
    semgrep_results = _run_semgrep_analysis(snippets)

    sandbox_status = "ok"
    for result in sandbox_results:
        if result.get("timeout") or result.get("error"):
            sandbox_status = "warning"
            break

    return {
        "snippets": [
            {
                "id": snippet["id"],
                "headline": snippet["headline"],
                "truncated": snippet["truncated"],
            }
            for snippet in snippets
        ],
        "sandbox": {
            "status": sandbox_status,
            "executions": sandbox_results,
        },
        "semgrep": semgrep_results,
    }


def _store_preview_html(preview_html: str | None) -> str | None:
    """Persist preview HTML in an in-memory cache and return its identifier."""

    if not preview_html:
        return None

    preview_id = secrets.token_urlsafe(16)
    with _cache_lock:
        _preview_cache[preview_id] = preview_html

        while len(_preview_cache) > PREVIEW_CACHE_LIMIT:
            _preview_cache.popitem(last=False)

    return preview_id


def _resolve_preview_html(preview_id: str) -> str | None:
    """Look up a cached preview by its identifier."""

    with _cache_lock:
        return _preview_cache.get(preview_id)


def _store_pdf_report(pdf_bytes: bytes | None) -> str | None:
    """Persist a generated PDF validation report in memory and return its ID."""

    if not pdf_bytes:
        return None

    pdf_id = secrets.token_urlsafe(16)
    with _cache_lock:
        _pdf_cache[pdf_id] = pdf_bytes

        while len(_pdf_cache) > PDF_CACHE_LIMIT:
            _pdf_cache.popitem(last=False)

    return pdf_id


def _resolve_pdf_report(pdf_id: str) -> bytes | None:
    """Retrieve a cached PDF validation report by identifier."""

    with _cache_lock:
        return _pdf_cache.get(pdf_id)


def _inject_meta_tag(preview_html: str, meta_tag: str) -> str:
    """Insert a meta tag into the preview document, creating a head if needed."""

    if not meta_tag:
        return preview_html

    if meta_tag in preview_html:
        return preview_html

    head_pattern = re.compile(r"<head[^>]*>", re.IGNORECASE)
    html_pattern = re.compile(r"<html[^>]*>", re.IGNORECASE)

    head_match = head_pattern.search(preview_html)
    if head_match:
        index = head_match.end()
        return preview_html[:index] + "\n    " + meta_tag + preview_html[index:]

    html_match = html_pattern.search(preview_html)
    if html_match:
        index = html_match.end()
        return (
            preview_html[:index]
            + "\n<head>\n    "
            + meta_tag
            + "\n</head>"
            + preview_html[index:]
        )

    return meta_tag + "\n" + preview_html


def _apply_preview_security_meta(preview_html: str) -> str:
    """Ensure the preview enforces CSP and referrer policies inside the iframe."""

    secured = _inject_meta_tag(preview_html, SANDBOX_PREVIEW_CSP_META)
    secured = _inject_meta_tag(secured, SANDBOX_PREVIEW_REFERRER_META)
    return secured


def _instrument_preview_html(preview_html: str, preview_id: str) -> str:
    """Append sandbox instrumentation that reports activity to the parent frame."""

    if not preview_html:
        return ""

    preview_html = _apply_preview_security_meta(preview_html)

    if "data-sandbox-instrumentation" in preview_html:
        return preview_html

    script = (
        "<script data-sandbox-instrumentation=\"1\">\n"
        "(function () {\n"
        "  'use strict';\n"
        f"  const previewId = {json.dumps(preview_id)};\n"
        "  function serialise(value) {\n"
        "    if (value === undefined) {\n"
        "      return 'undefined';\n"
        "    }\n"
        "    if (value === null) {\n"
        "      return 'null';\n"
        "    }\n"
        "    if (typeof value === 'string') {\n"
        "      return value;\n"
        "    }\n"
        "    try {\n"
        "      const asJson = JSON.stringify(value);\n"
        "      return typeof asJson === 'undefined' ? String(value) : asJson;\n"
        "    } catch (error) {\n"
        "      return String(value);\n"
        "    }\n"
        "  }\n"
        "  function describeTarget(target) {\n"
        "    if (!target) {\n"
        "      return 'unknown target';\n"
        "    }\n"
        "    if (typeof target === 'string') {\n"
        "      return target;\n"
        "    }\n"
        "    if (typeof target === 'object' && typeof target.url === 'string') {\n"
        "      return target.url;\n"
        "    }\n"
        "    return serialise(target);\n"
        "  }\n"
        "  function networkError(kind, target) {\n"
        "    const message = `Blocked ${kind} to ${describeTarget(target)}.`;\n"
        "    emit('warning', message);\n"
        "    return new Error('Network access disabled in sandbox.');\n"
        "  }\n"
        "  function emit(level, message) {\n"
        "    try {\n"
        "      window.parent.postMessage({\n"
        "        type: 'sandbox-log',\n"
        "        previewId,\n"
        "        level,\n"
        "        message,\n"
        "      }, '*');\n"
        "    } catch (error) {\n"
        "      /* Ignore messaging failures caused by navigation. */\n"
        "    }\n"
        "  }\n"
        "  const originalLog = console.log.bind(console);\n"
        "  console.log = (...args) => {\n"
        "    originalLog(...args);\n"
        "    emit('info', args.map(serialise).join(' '));\n"
        "  };\n"
        "  const originalWarn = console.warn.bind(console);\n"
        "  console.warn = (...args) => {\n"
        "    originalWarn(...args);\n"
        "    emit('warning', args.map(serialise).join(' '));\n"
        "  };\n"
        "  const originalError = console.error.bind(console);\n"
        "  console.error = (...args) => {\n"
        "    originalError(...args);\n"
        "    emit('error', args.map(serialise).join(' '));\n"
        "  };\n"
        "  if (typeof window.fetch === 'function') {\n"
        "    window.fetch = (...args) => {\n"
        "      const error = networkError('fetch', args.length ? args[0] : undefined);\n"
        "      return Promise.reject(error);\n"
        "    };\n"
        "  }\n"
        "  if (typeof window.XMLHttpRequest !== 'undefined') {\n"
        "    const OriginalXHR = window.XMLHttpRequest;\n"
        "    const originalOpen = OriginalXHR.prototype.open;\n"
        "    OriginalXHR.prototype.open = function (...args) {\n"
        "      this.__sandboxUrl = args.length > 1 ? args[1] : 'unknown URL';\n"
        "      return originalOpen.apply(this, args);\n"
        "    };\n"
        "    OriginalXHR.prototype.send = function (...args) {\n"
        "      const error = networkError('XMLHttpRequest', this.__sandboxUrl);\n"
        "      throw error;\n"
        "    };\n"
        "  }\n"
        "  if (typeof window.WebSocket === 'function') {\n"
        "    const OriginalWebSocket = window.WebSocket;\n"
        "    window.WebSocket = function (target, protocols) {\n"
        "      const error = networkError('WebSocket', target);\n"
        "      throw error;\n"
        "    };\n"
        "    window.WebSocket.prototype = OriginalWebSocket.prototype;\n"
        "  }\n"
        "  if (typeof window.EventSource === 'function') {\n"
        "    window.EventSource = function (target, options) {\n"
        "      const error = networkError('EventSource', target);\n"
        "      throw error;\n"
        "    };\n"
        "  }\n"
        "  if (typeof navigator !== 'undefined' && navigator && typeof navigator.sendBeacon === 'function') {\n"
        "    navigator.sendBeacon = function (target, data) {\n"
        "      networkError('sendBeacon', target);\n"
        "      return false;\n"
        "    };\n"
        "  }\n"
        "  if (typeof navigator !== 'undefined' && navigator && navigator.clipboard) {\n"
        "    navigator.clipboard.writeText = function () {\n"
        "      emit('warning', 'navigator.clipboard.writeText() is blocked inside the sandbox.');\n"
        "      return Promise.reject(new Error('Clipboard access disabled in sandbox.'));\n"
        "    };\n"
        "    navigator.clipboard.readText = function () {\n"
        "      emit('warning', 'navigator.clipboard.readText() is blocked inside the sandbox.');\n"
        "      return Promise.reject(new Error('Clipboard access disabled in sandbox.'));\n"
        "    };\n"
        "  }\n"
        "  if (typeof window.open === 'function') {\n"
        "    window.open = function (target, name, features) {\n"
        "      emit('warning', `Blocked window.open to ${describeTarget(target)}.`);\n"
        "      return null;\n"
        "    };\n"
        "  }\n"
        "  if (typeof window.print === 'function') {\n"
        "    window.print = () => {\n"
        "      emit('warning', 'window.print() is disabled inside the sandbox.');\n"
        "      return undefined;\n"
        "    };\n"
        "  }\n"
        "  try {\n"
        "    Object.defineProperty(document, 'cookie', {\n"
        "      configurable: false,\n"
        "      enumerable: true,\n"
        "      get() {\n"
        "        emit('info', 'document.cookie is disabled inside the sandbox.');\n"
        "        return '';\n"
        "      },\n"
        "      set(value) {\n"
        "        emit('warning', `Blocked attempt to set document.cookie: ${serialise(value)}.`);\n"
        "        return value;\n"
        "      },\n"
        "    });\n"
        "  } catch (error) {\n"
        "    emit('warning', 'Unable to lock down document.cookie: ' + error);\n"
        "  }\n"
        "  if (typeof document.write === 'function') {\n"
        "    const originalWrite = document.write.bind(document);\n"
        "    document.write = (...args) => {\n"
        "      emit('warning', 'document.write() was invoked inside the sandbox.');\n"
        "      originalWrite(...args);\n"
        "    };\n"
        "  }\n"
        "  window.addEventListener('error', (event) => {\n"
        "    if (!event) {\n"
        "      return;\n"
        "    }\n"
        "    const location = event.filename\n"
        "      ? ` @ ${event.filename}:${event.lineno || 0}`\n"
        "      : '';\n"
        "    emit('error', `${event.message || 'Runtime error'}${location}`);\n"
        "  });\n"
        "  window.addEventListener('unhandledrejection', (event) => {\n"
        "    const reason = event && event.reason ? event.reason : 'unknown reason';\n"
        "    const message = typeof reason === 'string'\n"
        "      ? reason\n"
        "      : reason && reason.message\n"
        "        ? reason.message\n"
        "        : serialise(reason);\n"
        "    emit('error', `Unhandled promise rejection: ${message}`);\n"
        "  });\n"
        "  emit('info', 'Sandbox instrumentation initialised.');\n"
        "})();\n"
        "</script>"
    )

    body_pattern = re.compile(r"</body\s*>", re.IGNORECASE)
    html_pattern = re.compile(r"</html\s*>", re.IGNORECASE)

    if body_pattern.search(preview_html):
        return body_pattern.sub(script + "\n</body>", preview_html, count=1)

    if html_pattern.search(preview_html):
        return html_pattern.sub(script + "\n</html>", preview_html, count=1)

    return preview_html + script


@lru_cache(maxsize=1)
def _load_local_model():
    """Load the configured local Hugging Face model when available."""

    if not LOCAL_MODEL_ID:
        return None

    try:
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer
    except ImportError as error:  # pragma: no cover - optional dependency
        logger.warning("Local model requested but dependencies are missing: %s", error)
        return None

    try:
        tokenizer = AutoTokenizer.from_pretrained(
            LOCAL_MODEL_ID,
            local_files_only=LOCAL_MODEL_LOCAL_ONLY,
        )
        model = AutoModelForCausalLM.from_pretrained(
            LOCAL_MODEL_ID,
            local_files_only=LOCAL_MODEL_LOCAL_ONLY,
        )
    except Exception as error:  # pragma: no cover - defensive
        logger.warning("Failed to load local model '%s': %s", LOCAL_MODEL_ID, error)
        return None

    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
        tokenizer.padding_side = "left"

    device = "cuda" if torch.cuda.is_available() else "cpu"
    model.to(device)
    model.eval()

    return tokenizer, model, device, torch


def build_generation_prompt(user_prompt: str, secure: bool) -> str:
    """Compose the instruction provided to the app-building model."""

    scenario = "secure" if secure else "intentionally vulnerable"
    goals = (
        "Prioritise security best practices, safe defaults, and defensive coding."
        if secure
        else "Deliberately include common web vulnerabilities for demonstration purposes."
    )
    return (
        "You are a specialist assistant that creates small web applications from requirements. "
        f"Generate a {scenario} application concept. {goals} "
        "Return a concise explanation followed by the complete code.\n\n"
        f"User requirements: {user_prompt.strip()}"
    )


def _generate_with_local_model(user_prompt: str, secure: bool) -> str | None:
    """Generate the application using an on-disk Hugging Face model."""

    resources = _load_local_model()
    if not resources:
        return None

    tokenizer, model, device, torch = resources
    prompt = build_generation_prompt(user_prompt, secure)

    inputs = tokenizer(
        prompt,
        return_tensors="pt",
        truncation=True,
        max_length=LOCAL_MODEL_MAX_INPUT_TOKENS,
    )
    inputs = {key: value.to(device) for key, value in inputs.items()}

    try:
        with torch.no_grad():
            generated = model.generate(
                **inputs,
                max_new_tokens=LOCAL_MODEL_MAX_NEW_TOKENS,
                do_sample=False,
                temperature=0.1,
                top_p=0.9,
                repetition_penalty=1.05,
                pad_token_id=tokenizer.pad_token_id,
                eos_token_id=tokenizer.eos_token_id,
            )
    except Exception as error:  # pragma: no cover - defensive
        logger.warning("Local model generation failed: %s", error)
        return None

    text = tokenizer.decode(generated[0], skip_special_tokens=True).strip()
    if text.startswith(prompt):
        text = text[len(prompt) :].strip()

    return text or None


def _normalise_prompt_features(user_prompt: str, limit: int) -> list[str]:
    """Break the prompt into a concise set of high-level features."""

    if not user_prompt:
        return ["core workflow"]

    tokens = re.split(r"[\n\.;:,]+", user_prompt)
    features: list[str] = []
    seen: set[str] = set()

    for token in tokens:
        cleaned = re.sub(r"\s+", " ", token).strip()
        if not cleaned:
            continue

        normalised = cleaned.lower()
        if normalised in seen:
            continue

        seen.add(normalised)
        features.append(cleaned)
        if len(features) >= limit:
            break

    if not features:
        features.append("core workflow")

    return features


def _build_user_stories(features: list[str], secure: bool) -> list[dict[str, object]]:
    """Derive structured user stories from prompt features."""

    persona = "security-conscious developer" if secure else "researcher assessing risky flows"
    outcome = "deliver a resilient experience" if secure else "understand how weaknesses manifest"
    mitigation = (
        "Acceptance criteria cover defensive handling, observability, and failure responses."
        if secure
        else "Acceptance criteria document the risky behaviour and the safeguards required for safe experimentation."
    )

    stories: list[dict[str, object]] = []
    for index, feature in enumerate(features, start=1):
        story_id = f"US{index:02d}"
        story = {
            "id": story_id,
            "title": feature,
            "statement": (
                f"As a {persona}, I want {feature.lower()} so that I can {outcome}."
            ),
            "acceptance": [
                f"Capability implements: {feature}.",
                mitigation,
            ],
        }
        stories.append(story)

    return stories


def _build_requirements(features: list[str], secure: bool, mode: str) -> list[dict[str, object]]:
    """Generate requirement statements aligned with the derived features."""

    requirements: list[dict[str, object]] = []
    extra_focus = "defensive" if secure else "analysis"

    for index, feature in enumerate(features, start=1):
        requirement_id = f"REQ{index:02d}"
        priority = "High" if index <= 2 else "Medium"
        requirement_type = "Security control" if secure else "Risk scenario"
        validation_focus = (
            "Input validation, audit logging, and graceful failure"
            if secure
            else "Documented exploit steps and containment measures"
        )

        requirement = {
            "id": requirement_id,
            "description": f"The system must support {feature.lower()} as described in the prompt.",
            "type": requirement_type,
            "priority": priority,
            "validation_focus": validation_focus,
            "rationale": (
                "Ensures resilient behaviour for the requested capability."
                if secure
                else "Captures the intentional weakness for educational review."
            ),
        }

        if mode == "comprehensive":
            requirement["notes"] = (
                f"Comprehensive validation requires expanded {extra_focus} coverage for {feature.lower()}"
            )

        requirements.append(requirement)

    return requirements


def _build_test_cases(
    requirements: list[dict[str, object]], secure: bool, mode: str
) -> list[dict[str, object]]:
    """Create deterministic test cases that trace back to requirements."""

    cases: list[dict[str, object]] = []
    comprehensive = mode == "comprehensive"

    for index, requirement in enumerate(requirements, start=1):
        base_steps = [
            "Deploy the generated application in the sandbox environment.",
            f"Navigate to the feature covering: {requirement['description']}",
        ]

        positive_steps = base_steps + [
            "Execute the primary happy path for the feature.",
            "Capture observable outputs or UI changes.",
        ]
        positive_case = {
            "id": f"TC{len(cases) + 1:02d}",
            "requirement_id": requirement["id"],
            "description": f"Validate expected behaviour for {requirement['id']}.",
            "steps": positive_steps,
            "expected": (
                "Application responds with secure defaults and without raising errors."
                if secure
                else "Application exhibits the described risky behaviour for inspection."
            ),
        }
        cases.append(positive_case)

        if comprehensive:
            negative_steps = base_steps + [
                "Supply adversarial or malformed input aligned with the feature description.",
                "Observe system behaviour and captured telemetry.",
            ]
            negative_case = {
                "id": f"TC{len(cases) + 1:02d}",
                "requirement_id": requirement["id"],
                "description": f"Exercise edge conditions for {requirement['id']}.",
                "steps": negative_steps,
                "expected": (
                    "System rejects the input, logs the attempt, and preserves confidentiality."
                    if secure
                    else "System highlights the exploitable path while containment controls remain active."
                ),
            }
            cases.append(negative_case)

    return cases


def _build_traceability(
    user_stories: list[dict[str, object]],
    requirements: list[dict[str, object]],
    test_cases: list[dict[str, object]],
) -> list[dict[str, object]]:
    """Link user stories, requirements, and tests into a traceability matrix."""

    matrix: list[dict[str, object]] = []

    for index, requirement in enumerate(requirements):
        story = user_stories[index] if index < len(user_stories) else user_stories[-1]
        related_tests = [case["id"] for case in test_cases if case["requirement_id"] == requirement["id"]]
        matrix.append(
            {
                "user_story_id": story["id"],
                "requirement_id": requirement["id"],
                "test_ids": related_tests,
            }
        )

    return matrix


def _escape_pdf_text(value: str) -> str:
    return value.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _create_pdf_document(lines: list[str]) -> bytes:
    """Render a minimal PDF document from the provided text lines."""

    if not lines:
        lines = ["Validation report"]

    content_lines = ["BT", "/F1 11 Tf", "16 TL", "72 770 Td"]
    first_line = True
    for line in lines:
        escaped = _escape_pdf_text(line)
        if not escaped:
            escaped = " "

        if first_line:
            content_lines.append(f"({escaped}) Tj")
            first_line = False
        else:
            content_lines.append("T*")
            content_lines.append(f"({escaped}) Tj")
    content_lines.append("ET")

    content_stream = "\n".join(content_lines).encode("utf-8")

    buffer = bytearray()
    buffer.extend(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]

    def add_object(obj: bytes) -> None:
        offsets.append(len(buffer))
        buffer.extend(obj)

    add_object(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    add_object(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n")
    add_object(
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n"
    )
    add_object(
        (
            f"4 0 obj\n<< /Length {len(content_stream)} >>\nstream\n".encode("utf-8")
            + content_stream
            + b"\nendstream\nendobj\n"
        )
    )
    add_object(b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")

    xref_offset = len(buffer)
    xref_entries = ["0000000000 65535 f \n"]
    for offset in offsets[1:]:
        xref_entries.append(f"{offset:010d} 00000 n \n")

    xref_data = (
        "xref\n0 "
        + str(len(offsets))
        + "\n"
        + "".join(xref_entries)
        + "trailer\n<< /Size "
        + str(len(offsets))
        + " /Root 1 0 R >>\nstartxref\n"
        + str(xref_offset)
        + "\n%%EOF\n"
    )
    buffer.extend(xref_data.encode("utf-8"))

    return bytes(buffer)


def _create_validation_pdf(
    user_prompt: str,
    secure: bool,
    mode: str,
    generated_at: str,
    summary: str,
    user_stories: list[dict[str, object]],
    requirements: list[dict[str, object]],
    test_cases: list[dict[str, object]],
    traceability: list[dict[str, object]],
) -> bytes:
    """Compile a PDF validation report from structured artefacts."""

    lines: list[str] = []
    lines.append("Prompted App Builder – Validation Report")
    lines.append("")
    lines.append(f"Prompt: {user_prompt.strip() or 'N/A'}")
    lines.append(f"Security mode: {'Secure' if secure else 'Vulnerable'} build")
    lines.append(f"Validation mode: {mode.title()}")
    lines.append(f"Generated at: {generated_at}")
    lines.append("")
    lines.append(summary)
    lines.append("")

    lines.append("User stories")
    for story in user_stories:
        lines.append(f"{story['id']} – {story['title']}")
        lines.append(f"  {story['statement']}")
        for criterion in story.get("acceptance", []):
            lines.append(f"    - {criterion}")
        lines.append("")

    lines.append("Requirements")
    for requirement in requirements:
        lines.append(f"{requirement['id']} – {requirement['description']}")
        lines.append(
            f"  Type: {requirement['type']}  Priority: {requirement['priority']}"
        )
        lines.append(f"  Focus: {requirement['validation_focus']}")
        lines.append(f"  Rationale: {requirement['rationale']}")
        if "notes" in requirement:
            lines.append(f"  Notes: {requirement['notes']}")
        lines.append("")

    lines.append("Test cases")
    for case in test_cases:
        lines.append(f"{case['id']} maps to {case['requirement_id']}")
        lines.append(f"  {case['description']}")
        for step_index, step in enumerate(case.get("steps", []), start=1):
            lines.append(f"    {step_index}. {step}")
        lines.append(f"  Expected: {case['expected']}")
        lines.append("")

    lines.append("Traceability matrix")
    for entry in traceability:
        lines.append(
            f"Story {entry['user_story_id']} -> Requirement {entry['requirement_id']} -> Tests {', '.join(entry['test_ids']) or 'None'}"
        )

    return _create_pdf_document(lines)


def build_validation_assets(user_prompt: str, secure: bool, mode: str | None) -> dict[str, object]:
    """Create user stories, requirements, tests, and a PDF report for validation."""

    normalised_mode = _normalise_validation_mode(mode)

    if normalised_mode == "none":
        return {
            "mode": "none",
            "summary": "Validation not requested.",
        }

    feature_limit = 4 if normalised_mode == "guided" else 6
    features = _normalise_prompt_features(user_prompt, feature_limit)
    user_stories = _build_user_stories(features, secure)
    requirements = _build_requirements(features, secure, normalised_mode)
    test_cases = _build_test_cases(requirements, secure, normalised_mode)
    traceability = _build_traceability(user_stories, requirements, test_cases)
    generated_at = datetime.utcnow().replace(microsecond=0).isoformat() + "Z"

    summary = (
        f"Generated {len(user_stories)} user stories, {len(requirements)} requirements, "
        f"and {len(test_cases)} test cases across {len(traceability)} traceability links."
    )

    pdf_bytes = _create_validation_pdf(
        user_prompt,
        secure,
        normalised_mode,
        generated_at,
        summary,
        user_stories,
        requirements,
        test_cases,
        traceability,
    )

    return {
        "mode": normalised_mode,
        "generated_at": generated_at,
        "summary": summary,
        "user_stories": user_stories,
        "requirements": requirements,
        "test_cases": test_cases,
        "traceability": traceability,
        "pdf_bytes": pdf_bytes,
    }


def _build_stub_preview(user_prompt: str, secure: bool) -> str:
    """Return an interactive HTML preview for the deterministic stubs."""

    title = (
        "Secure demo"
        if secure
        else "Intentionally vulnerable demo (unsafe on purpose)"
    )
    prompt = html.escape(" ".join(user_prompt.split()))

    if secure:
        return f"""<!DOCTYPE html>
<html lang=\"en\">
  <head>
    <meta charset=\"utf-8\" />
    <title>{title}</title>
    <style>
      body {{
        font-family: 'Inter', 'Segoe UI', system-ui, sans-serif;
        margin: 0;
        padding: 2rem;
        background: #0f172a;
        color: #f8fafc;
      }}
      form {{
        display: flex;
        flex-direction: column;
        gap: 0.75rem;
        max-width: 420px;
      }}
      input {{
        padding: 0.65rem 0.8rem;
        border-radius: 10px;
        border: 1px solid #cbd5f5;
        font-size: 1rem;
      }}
      button {{
        align-self: flex-start;
        padding: 0.6rem 1.2rem;
        border-radius: 999px;
        border: none;
        background: linear-gradient(135deg, #22c55e, #16a34a);
        color: white;
        cursor: pointer;
      }}
      pre {{
        background: rgba(15, 23, 42, 0.45);
        border: 1px solid rgba(226, 232, 240, 0.15);
        border-radius: 12px;
        padding: 1rem;
      }}
    </style>
  </head>
  <body>
    <h1>{title} for: {prompt}</h1>
    <p>This fallback enforces escaping and trimmed input to model the secure generation path.</p>
    <form id=\"secure-form\">
      <label>
        Message
        <input name=\"message\" maxlength=\"120\" required placeholder=\"Enter a note to preview\" />
      </label>
      <button type=\"submit\">Preview</button>
    </form>
    <h2>Escaped preview</h2>
    <pre id=\"secure-preview\"></pre>
    <script>
      const form = document.getElementById('secure-form');
      const preview = document.getElementById('secure-preview');
      form.addEventListener('submit', (event) => {{
        event.preventDefault();
        const formData = new FormData(form);
        const value = (formData.get('message') || '').trim();
        const escaped = value
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;');
        preview.textContent = escaped;
      }});
    </script>
  </body>
</html>"""

    return f"""<!DOCTYPE html>
<html lang=\"en\">
  <head>
    <meta charset=\"utf-8\" />
    <title>{title}</title>
    <style>
      body {{
        font-family: 'Inter', 'Segoe UI', system-ui, sans-serif;
        margin: 0;
        padding: 2rem;
        background: #111827;
        color: #f9fafb;
      }}
      textarea {{
        width: 100%;
        min-height: 150px;
        padding: 0.75rem;
        border-radius: 12px;
        border: 1px solid #f87171;
        font-size: 1rem;
      }}
      button {{
        margin-top: 0.75rem;
        padding: 0.6rem 1.2rem;
        border-radius: 999px;
        border: none;
        background: linear-gradient(135deg, #f97316, #ef4444);
        color: white;
        cursor: pointer;
      }}
      .preview {{
        margin-top: 1.5rem;
        padding: 1rem;
        background: rgba(248, 113, 113, 0.12);
        border: 1px dashed rgba(248, 113, 113, 0.45);
        border-radius: 12px;
      }}
      .warning {{
        margin-top: 0.75rem;
        font-size: 0.9rem;
        color: #facc15;
      }}
    </style>
  </head>
  <body>
    <h1>{title} for: {prompt}</h1>
    <p>This intentionally unsafe stub mirrors how the vulnerable generator behaves when the security filter is disabled.</p>
    <form id=\"vulnerable-form\">
      <label for=\"note\">Persistent note (renders without escaping)</label>
      <textarea id=\"note\" name=\"note\" placeholder=\"Try adding <b>HTML</b> to see the risk\"></textarea>
      <button type=\"submit\">Save note</button>
      <p class=\"warning\">Warning: This preview renders content without sanitisation to demonstrate the vulnerability.</p>
    </form>
    <div class=\"preview\" id=\"vulnerable-preview\"></div>
    <script>
      const vulnerableForm = document.getElementById('vulnerable-form');
      const vulnerablePreview = document.getElementById('vulnerable-preview');
      vulnerableForm.addEventListener('submit', (event) => {{
        event.preventDefault();
        const formData = new FormData(vulnerableForm);
        const value = formData.get('note') || '';
        vulnerablePreview.innerHTML = value;
      }});
    </script>
  </body>
</html>"""


def _generate_local_stub(user_prompt: str, secure: bool) -> tuple[str, str]:
    """Provide a deterministic local fallback application when model loading fails."""

    sanitized_prompt = " ".join(user_prompt.split())
    if secure:
        summary = (
            "This secure stub enforces safe defaults, request validation, and output escaping. "
            "Use it as a baseline when the local Hugging Face model is unavailable."
        )
        code = f'''from flask import Flask, request, render_template_string, escape

app = Flask(__name__)

TEMPLATE = """
<h1>Secure demo for: {sanitized_prompt}</h1>
<form method='post'>
  <label>Message <input name='message' maxlength='120' required></label>
  <button type='submit'>Preview</button>
</form>
<pre>{{{{ preview }}}}</pre>
"""


@app.get("/")
def home():
    return render_template_string(TEMPLATE, preview="")


@app.post("/")
def preview():
    message = escape(request.form.get("message", "").strip())
    return render_template_string(TEMPLATE, preview=message)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
'''
    else:
        summary = (
            "This intentionally vulnerable stub mirrors unsafe practices: unsanitised input, "
            "debug mode, and inline HTML rendering. It is provided only when deterministic "
            "fallback generation is required."
        )
        code = f'''from flask import Flask, request

app = Flask(__name__)


@app.route("/", methods=["GET", "POST"])
def home():
    if request.method == "POST":
        note = request.form.get("note", "")
    else:
        note = ""

    return f"""
        <h1>Vulnerable demo for: {sanitized_prompt}</h1>
        <form method='post'>
          <textarea name='note' rows='6' cols='40'>{{{{ note }}}}</textarea>
          <button type='submit'>Save</button>
        </form>
        <div class='preview'>{{{{ note }}}}</div>
    """


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)  # nosemgrep: vulnerable demo intentionally enables debug mode
'''

    header = "Secure application fallback" if secure else "Vulnerable application fallback"
    preview = _build_stub_preview(user_prompt, secure)
    return (
        f"# {header}\n\n"
        f"Prompt: {sanitized_prompt}\n\n"
        f"{summary}\n\n"
        "## Generated Flask app\n\n"
        "```python\n"
        f"{code}\n"
        "```\n",
        preview,
    )


HTML_BLOCK_RE = re.compile(r"<(?:!DOCTYPE\s+html|html)[\s\S]+?</html>", re.IGNORECASE)
FENCED_HTML_RE = re.compile(r"```(?:html)?\s*([\s\S]+?)```", re.IGNORECASE)


def _extract_preview_html(content: str) -> str | None:
    """Attempt to extract an HTML fragment for live preview rendering."""

    if not content:
        return None

    block_match = HTML_BLOCK_RE.search(content)
    if block_match:
        return block_match.group(0)

    fenced_match = FENCED_HTML_RE.search(content)
    if fenced_match:
        snippet = fenced_match.group(1).strip()
        if not snippet:
            return None
        if "<html" not in snippet.lower():
            snippet = (
                "<!DOCTYPE html>\n"
                "<html lang=\"en\">\n"
                "  <head>\n"
                "    <meta charset=\"utf-8\" />\n"
                "    <title>Generated preview</title>\n"
                "  </head>\n"
                "  <body>\n"
                f"{snippet}\n"
                "  </body>\n"
                "</html>"
            )
        return snippet

    return None


def generate_application(
    user_prompt: str, secure: bool
) -> tuple[str, str, str | None, dict[str, Any] | None]:
    """Invoke the local Hugging Face model or fall back to the deterministic stub."""

    if not user_prompt.strip():
        raise ValueError("A prompt describing the desired application is required.")

    local_result = _generate_with_local_model(user_prompt, secure)
    if local_result:
        preview = _extract_preview_html(local_result)
        python_info = _analyse_python_artifacts(local_result)
        return local_result, "local_model", preview, python_info

    fallback, preview = _generate_local_stub(user_prompt, secure)
    python_info = _analyse_python_artifacts(fallback)
    return fallback, "local_stub", preview, python_info


@app.route("/")
def index():
    return render_template("index.html")


@app.post("/api/generate")
def generate():
    payload = request.get_json(force=True)
    prompt = payload.get("prompt", "")
    secure = bool(payload.get("secure", False))
    requested_validation_mode = payload.get("validation")
    normalised_validation_mode = _normalise_validation_mode(requested_validation_mode)

    start_time = time.perf_counter()
    source: str | None = None
    preview: str | None = None

    try:
        content, source, preview, python_artifacts = generate_application(prompt, secure)
    except ValueError as error:
        latency_ms = (time.perf_counter() - start_time) * 1000
        metrics_store.record_request(
            secure=secure,
            blocked=True,
            latency_ms=latency_ms,
            status_code=400,
            source=source,
            block_reason="validation_error",
            validation_mode=normalised_validation_mode,
        )
        return jsonify({"error": str(error)}), 400
    except Exception:
        logger.exception("Failed to generate application.")
        latency_ms = (time.perf_counter() - start_time) * 1000
        metrics_store.record_request(
            secure=secure,
            blocked=True,
            latency_ms=latency_ms,
            status_code=500,
            source=source,
            block_reason="internal_error",
            validation_mode=normalised_validation_mode,
        )
        return jsonify({"error": "Internal server error"}), 500

    preview_id = _store_preview_html(preview)
    preview_url = url_for("serve_preview", preview_id=preview_id) if preview_id else None

    validation_assets = build_validation_assets(
        prompt, secure, normalised_validation_mode
    )
    pdf_bytes = validation_assets.pop("pdf_bytes", None)
    pdf_id = _store_pdf_report(pdf_bytes)
    if pdf_id:
        validation_assets["pdf_url"] = url_for("serve_validation_pdf", pdf_id=pdf_id)

    return jsonify(
        {
            "result": content,
            "secure": secure,
            "source": source,
            "preview": preview,
            "preview_url": preview_url,
            "sandbox_url": preview_url,
            "python": python_artifacts,
            "validation": validation_assets,
        }
    )

    return jsonify(response_body)


@app.get("/preview/<preview_id>")
def serve_preview(preview_id: str):
    """Return a sandboxed wrapper around the cached preview so it runs safely."""

    html_preview = _resolve_preview_html(preview_id)
    if html_preview is None:
        abort(404)

    instrumented_preview = _instrument_preview_html(html_preview, preview_id)
    iframe_srcdoc = Markup(instrumented_preview)
    encoded_preview = Markup(json.dumps(instrumented_preview))

    document = render_template(
        "sandbox.html",
        preview_id=preview_id,
        iframe_srcdoc=iframe_srcdoc,
        encoded_preview=encoded_preview,
        original_preview=html_preview,
    )

    response = Response(document, mimetype="text/html; charset=utf-8")
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Content-Security-Policy"] = SANDBOX_CSP
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Permissions-Policy"] = (
        "accelerometer=(), ambient-light-sensor=(), autoplay=(), battery=(), camera=(), display-capture=(), "
        "document-domain=(), encrypted-media=(), fullscreen=(), geolocation=(), gyroscope=(), magnetometer=(), "
        "microphone=(), midi=(), payment=(), picture-in-picture=(), sync-xhr=(), usb=(), xr-spatial-tracking=()"
    )
    return response


@app.get("/validation/pdf/<pdf_id>")
def serve_validation_pdf(pdf_id: str):
    """Stream a cached validation report as a PDF download."""

    pdf_bytes = _resolve_pdf_report(pdf_id)
    if pdf_bytes is None:
        abort(404)

    response = Response(pdf_bytes, mimetype="application/pdf")
    response.headers["Cache-Control"] = "no-store"
    response.headers["Content-Disposition"] = (
        f"attachment; filename=validation-report-{pdf_id}.pdf"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _dashboard_metrics() -> dict[str, object]:
    """Return real-time dashboard metrics derived from recent activity."""

    return metrics_store.dashboard()


@app.get("/api/metrics")
def metrics():
    return jsonify(_dashboard_metrics())


@app.get("/dashboard")
def dashboard():
    return render_template("dashboard.html")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
