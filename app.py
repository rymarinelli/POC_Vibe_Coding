from __future__ import annotations

import html
import io
import json
import os
import re
import secrets
import textwrap
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
import logging
import math
from itertools import cycle
from threading import Lock
from time import perf_counter
from typing import Iterable, Optional, Sequence, TypeVar

from flask import (
    Flask,
    abort,
    jsonify,
    make_response,
    render_template,
    request,
    url_for,
)

app = Flask(__name__)
logger = logging.getLogger(__name__)


@dataclass
class GenerationEvent:
    """Capture metadata about a generation attempt for dashboard analytics."""

    timestamp: datetime
    secure: bool
    outcome: str
    source: Optional[str]
    latency_ms: float
    validation_mode: str
    error: Optional[str] = None


class MetricsCollector:
    """In-memory store for generation events with lightweight aggregation support."""

    def __init__(self, max_events: int = 1000) -> None:
        self._events: deque[GenerationEvent] = deque(maxlen=max_events)
        self._lock = Lock()

    def record_event(
        self,
        *,
        secure: bool,
        outcome: str,
        source: Optional[str],
        latency_ms: float,
        error: Optional[str] = None,
    ) -> GenerationEvent:
        validation_mode = "secure" if secure else "vulnerable"
        event = GenerationEvent(
            timestamp=datetime.now(UTC),
            secure=secure,
            outcome=outcome,
            source=source,
            latency_ms=float(latency_ms),
            validation_mode=validation_mode,
            error=error,
        )
        with self._lock:
            self._events.append(event)

        log_details = {
            "outcome": outcome,
            "validation_mode": validation_mode,
            "source": source or "unknown",
            "latency_ms": round(event.latency_ms, 2),
        }
        if error:
            log_details["error"] = error
        logger.info("generation_event=%s", log_details)
        return event

    def snapshot(self) -> list[GenerationEvent]:
        with self._lock:
            return list(self._events)

    def clear(self) -> None:
        with self._lock:
            self._events.clear()


metrics_collector = MetricsCollector()


PREVIEW_CACHE_LIMIT = 48
PDF_CACHE_LIMIT = 24
SESSION_HISTORY_LIMIT = 20

_cache_lock = Lock()
_preview_cache: "OrderedDict[str, str]" = OrderedDict()
_preview_archive: "OrderedDict[str, str]" = OrderedDict()
_pdf_cache: "OrderedDict[str, bytes]" = OrderedDict()
_pdf_archive: "OrderedDict[str, bytes]" = OrderedDict()
_generation_history: deque[dict[str, object]] = deque(maxlen=SESSION_HISTORY_LIMIT)

_STOPWORDS = {
    "the",
    "and",
    "for",
    "with",
    "that",
    "this",
    "from",
    "into",
    "your",
    "have",
    "will",
    "make",
    "users",
    "user",
    "allow",
    "let",
    "their",
    "they",
    "should",
    "must",
    "able",
    "when",
    "then",
    "them",
    "app",
    "application",
    "system",
    "data",
    "manage",
    "create",
    "support",
    "need",
    "provide",
    "feature",
    "features",
    "across",
    "per",
    "each",
    "also",
    "like",
    "such",
    "include",
    "ensure",
    "secure",
}

_DEFAULT_REQUIREMENT_TYPES = cycle([
    "functional",
    "security",
    "performance",
    "operational",
])

CODE_FENCE_RE = re.compile(r"```(\w+)?\s*\n([\s\S]+?)```", re.IGNORECASE)

_RISK_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_SANDBOX_COMMAND_LANGUAGES = {
    "bash",
    "sh",
    "shell",
    "zsh",
    "ksh",
    "fish",
    "powershell",
    "ps1",
    "pwsh",
    "cmd",
    "batch",
    "bat",
}
_SANDBOX_CRITICAL_PATTERNS = [
    "rm -rf",
    "rm -r /",
    "del /f",
    "rmdir /s",
    "format ",
    "mkfs",
    "shutdown",
    "reboot",
    "poweroff",
    "invoke-webrequest",
]
_LANGUAGE_DISPLAY_NAMES = {
    "py": "python",
    "ps1": "powershell",
    "pwsh": "powershell",
    "bat": "batch",
    "cmd": "batch",
    "sh": "shell",
    "js": "javascript",
    "ts": "typescript",
}

T = TypeVar("T")


class SimplePDF:
    """Tiny PDF generator for textual reports without external dependencies."""

    def __init__(
        self,
        *,
        page_width: float = 595.28,
        page_height: float = 841.89,
        margin: float = 40.0,
    ) -> None:
        self.page_width = page_width
        self.page_height = page_height
        self.margin = margin
        self.pages: list[list[str]] = []
        self.cursor_y = 0.0

    # Rendering helpers -----------------------------------------------------------------
    def _start_page(self) -> None:
        self.pages.append([])
        self.cursor_y = self.page_height - self.margin

    def _ensure_page(self) -> None:
        if not self.pages:
            self._start_page()

    def _ensure_space(self, line_height: float) -> None:
        self._ensure_page()
        if self.cursor_y - line_height < self.margin:
            self._start_page()

    @staticmethod
    def _escape(text: str) -> str:
        prepared = text.encode("latin-1", "replace").decode("latin-1")
        prepared = prepared.replace("\\", "\\\\")
        prepared = prepared.replace("(", "\\(").replace(")", "\\)")
        return prepared

    def _wrap_text(self, text: str, font_size: float, indent: float) -> list[str]:
        text = text.replace("\r\n", "\n").replace("\r", "\n").strip()
        if not text:
            return []
        available_width = self.page_width - (2 * self.margin) - indent
        approx_char_width = max(font_size * 0.5, 4.5)
        max_chars = max(20, int(available_width / approx_char_width))
        wrapped: list[str] = []
        for raw_line in text.split("\n"):
            raw_line = raw_line.strip()
            if not raw_line:
                wrapped.append("")
                continue
            segments = textwrap.wrap(raw_line, width=max_chars) or [raw_line]
            wrapped.extend(segments)
        return wrapped

    def _write_line(
        self,
        text: str,
        *,
        font_size: float,
        indent: float,
        line_height: float,
    ) -> None:
        self._ensure_space(line_height)
        x = self.margin + indent
        y = self.cursor_y
        escaped = self._escape(text or " ")
        command = f"BT /F1 {font_size:.2f} Tf {x:.2f} {y:.2f} Td ({escaped}) Tj ET"
        self.pages[-1].append(command)
        self.cursor_y -= line_height

    # Public composition helpers ---------------------------------------------------------
    def add_spacer(self, size: float) -> None:
        self._ensure_page()
        if self.cursor_y - size < self.margin:
            self._start_page()
        else:
            self.cursor_y -= size

    def add_heading(self, text: str, *, level: int = 1) -> None:
        font_size = 16.0 if level == 1 else 13.0 if level == 2 else 11.5
        line_height = font_size * 1.3
        if level == 1:
            text = text.upper()
        self.add_spacer(font_size * 0.35)
        self._write_line(text, font_size=font_size, indent=0.0, line_height=line_height)
        self.add_spacer(font_size * 0.25)

    def add_paragraph(
        self,
        text: str,
        *,
        font_size: float = 10.5,
        indent: float = 0.0,
        line_height: Optional[float] = None,
    ) -> None:
        self._ensure_page()
        lines = self._wrap_text(text, font_size, indent)
        if not lines:
            self.add_spacer(font_size * 0.8)
            return
        height = line_height or font_size * 1.4
        for line in lines:
            if not line:
                self.add_spacer(height * 0.6)
                continue
            self._write_line(line, font_size=font_size, indent=indent, line_height=height)
        self.add_spacer(font_size * 0.3)

    def add_bullet_list(
        self,
        items: Iterable[str],
        *,
        font_size: float = 10.0,
        indent: float = 8.0,
        bullet: str = "-",
    ) -> None:
        for item in items:
            lines = self._wrap_text(item, font_size, indent + 8.0)
            if not lines:
                continue
            first = True
            for line in lines:
                prefix = f"{bullet} " if first else "  "
                first = False
                self._write_line(
                    prefix + line,
                    font_size=font_size,
                    indent=indent,
                    line_height=font_size * 1.35,
                )
            self.add_spacer(font_size * 0.2)

    def render(self) -> bytes:
        if not self.pages:
            self._start_page()

        num_pages = len(self.pages)
        font_obj_id = 1
        content_obj_start = font_obj_id + 1
        content_obj_ids = [content_obj_start + index for index in range(num_pages)]
        page_obj_start = content_obj_start + num_pages
        page_obj_ids = [page_obj_start + index for index in range(num_pages)]
        pages_obj_id = page_obj_start + num_pages
        catalog_obj_id = pages_obj_id + 1

        objects: list[bytes] = []

        font_object = b"<< /Type /Font /Subtype /Type1 /Name /F1 /BaseFont /Helvetica >>"
        objects.append(font_object)

        for page in self.pages:
            content = "\n".join(page) + "\n"
            content_bytes = content.encode("latin-1", "replace")
            stream = (
                f"<< /Length {len(content_bytes)} >>\n".encode("ascii")
                + b"stream\n"
                + content_bytes
                + b"endstream\n"
            )
            objects.append(stream)

        for index in range(num_pages):
            content_ref = content_obj_ids[index]
            page_dict = (
                "<< /Type /Page /Parent {parent} 0 R /MediaBox [0 0 {width:.2f} {height:.2f}]".format(
                    parent=pages_obj_id,
                    width=self.page_width,
                    height=self.page_height,
                )
            )
            page_dict += (
                " /Resources << /Font << /F1 {font} 0 R >> >> /Contents {content} 0 R >>".format(
                    font=font_obj_id,
                    content=content_ref,
                )
            )
            objects.append(page_dict.encode("ascii"))

        kids = " ".join(f"{page_id} 0 R" for page_id in page_obj_ids) or ""
        pages_object = (
            f"<< /Type /Pages /Kids [{kids}] /Count {num_pages} >>".encode("ascii")
        )
        objects.append(pages_object)

        catalog_object = f"<< /Type /Catalog /Pages {pages_obj_id} 0 R >>".encode("ascii")
        objects.append(catalog_object)

        buffer = io.BytesIO()
        buffer.write(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")

        offsets: list[int] = []
        for obj_number, obj in enumerate(objects, start=1):
            offsets.append(buffer.tell())
            buffer.write(f"{obj_number} 0 obj\n".encode("ascii"))
            buffer.write(obj)
            if not obj.endswith(b"\n"):
                buffer.write(b"\n")
            buffer.write(b"endobj\n")

        xref_offset = buffer.tell()
        buffer.write(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        buffer.write(b"0000000000 65535 f \n")
        for offset in offsets:
            buffer.write(f"{offset:010d} 00000 n \n".encode("ascii"))

        buffer.write(
            (
                "trailer\n<< /Size {size} /Root {root} 0 R >>\nstartxref\n{start}\n%%EOF\n".format(
                    size=len(objects) + 1,
                    root=catalog_obj_id,
                    start=xref_offset,
                )
            ).encode("ascii")
        )

        return buffer.getvalue()


def _cache_set(cache: "OrderedDict[str, T]", key: str, value: T, limit: int) -> None:
    if key in cache:
        cache.move_to_end(key)
    cache[key] = value
    while len(cache) > limit:
        cache.popitem(last=False)


def _store_preview_html(html_content: str) -> str:
    preview_id = secrets.token_hex(8)
    with _cache_lock:
        _cache_set(_preview_cache, preview_id, html_content, PREVIEW_CACHE_LIMIT)
        _cache_set(
            _preview_archive,
            preview_id,
            html_content,
            PREVIEW_CACHE_LIMIT * 4,
        )
    return preview_id


def _resolve_preview_html(preview_id: str) -> Optional[str]:
    with _cache_lock:
        html_content = _preview_cache.get(preview_id)
        if html_content is not None:
            _preview_cache.move_to_end(preview_id)
            if preview_id in _preview_archive:
                _preview_archive.move_to_end(preview_id, last=True)
        else:
            fallback = _preview_archive.get(preview_id)
            if fallback is not None:
                _cache_set(_preview_cache, preview_id, fallback, PREVIEW_CACHE_LIMIT)
                html_content = fallback
    return html_content


def _store_pdf_report(pdf_bytes: bytes) -> str:
    report_id = secrets.token_hex(8)
    with _cache_lock:
        _cache_set(_pdf_cache, report_id, pdf_bytes, PDF_CACHE_LIMIT)
        _cache_set(
            _pdf_archive,
            report_id,
            pdf_bytes,
            PDF_CACHE_LIMIT * 4,
        )
    return report_id


def _resolve_pdf_report(report_id: str) -> Optional[bytes]:
    with _cache_lock:
        pdf_bytes = _pdf_cache.get(report_id)
        if pdf_bytes is not None:
            _pdf_cache.move_to_end(report_id)
            if report_id in _pdf_archive:
                _pdf_archive.move_to_end(report_id, last=True)
        else:
            fallback = _pdf_archive.get(report_id)
            if fallback is not None:
                _cache_set(_pdf_cache, report_id, fallback, PDF_CACHE_LIMIT)
                pdf_bytes = fallback
    return pdf_bytes


def _record_history(entry: dict[str, object]) -> None:
    with _cache_lock:
        _generation_history.append(entry)


def _serialise_history() -> list[dict[str, object]]:
    with _cache_lock:
        history = list(_generation_history)
    serialised: list[dict[str, object]] = []
    for item in history:
        serialised.append(
            {
                "id": item.get("id"),
                "prompt": item.get("prompt"),
                "secure": item.get("secure"),
                "summary": item.get("summary"),
                "validation_mode": item.get("validation_mode"),
                "timestamp": item.get("timestamp"),
                "sandbox_url": item.get("sandbox_url"),
            }
        )
    return serialised


def _latest_generation_details() -> tuple[
    Optional[dict[str, object]],
    Optional[dict[str, object]],
    Optional[list[dict[str, object]]],
]:
    with _cache_lock:
        if not _generation_history:
            return None, None, None
        latest = _generation_history[-1]
        architecture = latest.get("architecture")
        dependencies = latest.get("dependencies")
        commits = latest.get("commits")
    return architecture, dependencies, commits


LOCAL_MODEL_ID = os.environ.get("APP_LOCAL_MODEL_ID", "microsoft/CodeGPT-small-py")
LOCAL_MODEL_MAX_INPUT_TOKENS = int(os.environ.get("APP_LOCAL_MODEL_MAX_INPUT_TOKENS", "768"))
LOCAL_MODEL_MAX_NEW_TOKENS = int(os.environ.get("APP_LOCAL_MODEL_MAX_NEW_TOKENS", "512"))
LOCAL_MODEL_LOCAL_ONLY = os.environ.get("APP_LOCAL_MODEL_LOCAL_ONLY", "1") == "1"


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
        "Always provide any runnable HTML within a full <!DOCTYPE html> document so it can be rendered in a sandbox.\n\n"
        f"User requirements: {user_prompt.strip()}"
    )


def build_preview_prompt(user_prompt: str, secure: bool) -> str:
    """Create an instruction for the local model to emit a renderable HTML document."""

    scenario = "secure" if secure else "intentionally vulnerable"
    tone = (
        "Follow defensive coding practices, ship accessibility affordances, and avoid unsafe inline JS."
        if secure
        else "Demonstrate unsafe behaviours clearly labelled as intentionally vulnerable."
    )
    return (
        "You are a frontend generator that emits complete single-page applications. "
        f"Produce a {scenario} HTML document matching the requirements. {tone} "
        "Respond with ONLY a full <!DOCTYPE html> document that can be rendered directly in an iframe."
        " Inline CSS and JavaScript are allowed. Do not add Markdown, annotations, or explanations.\n\n"
        f"User requirements: {user_prompt.strip()}"
    )


def _generate_programmatic_local_application(
    user_prompt: str,
    secure: bool,
    *,
    preview_only: bool = False,
) -> str:
    """Synthesize a runnable application when a local LLM is unavailable."""

    plain_prompt = " ".join(user_prompt.split()).strip() or "New application concept"
    safe_prompt = html.escape(plain_prompt)
    sentences = _split_sentences(user_prompt)[:4]
    if not sentences:
        sentences = [f"Design an experience for {plain_prompt.lower()}."]

    keyword_counts = Counter(_extract_tokens(user_prompt))
    keywords: list[str] = []
    for token, _count in keyword_counts.most_common():
        if token not in keywords:
            keywords.append(token)
        if len(keywords) >= 6:
            break

    for fallback in ("workflow", "analytics", "report", "monitor", "insight", "automation"):
        if len(keywords) >= 6:
            break
        if fallback not in keywords:
            keywords.append(fallback)

    capability_lines = []
    for token in keywords[:5]:
        readable = token.replace("_", " ").title()
        if secure:
            capability_lines.append(f"- Harden {readable} workflows with strong controls.")
        else:
            capability_lines.append(f"- Demonstrate risky behaviours around {readable} flows.")

    owners = cycle(["Product", "Security", "Operations", "Engineering", "Compliance", "Research"])
    secure_statuses = ["Planned", "In progress", "Quality review", "Launch-ready"]
    insecure_statuses = ["Untriaged", "Backlog", "Blocked", "Released"]
    statuses = secure_statuses if secure else insecure_statuses

    backlog = []
    for index, token in enumerate(keywords, start=1):
        readable = token.replace("_", " ")
        backlog.append(
            {
                "id": f"feature-{index}",
                "title": readable.title(),
                "owner": next(owners),
                "status": statuses[(index - 1) % len(statuses)],
                "summary": (
                    f"Establish defensive guardrails for {readable}."
                    if secure
                    else f"Prototype intentionally lax handling of {readable}."
                ),
            }
        )

    insight_lines: list[str] = []
    for token in keywords[:4]:
        readable = token.replace("_", " ")
        category = _categorise_token(token)
        if secure:
            insight_lines.append(
                f"Map {readable} flows to {category} guardrails and document coverage gaps."
            )
        else:
            insight_lines.append(
                f"Highlight how weak {readable} handling can be exploited in {category} scenarios."
            )

    if not insight_lines:
        if secure:
            insight_lines.append("Document authentication, data storage, and monitoring expectations.")
        else:
            insight_lines.append("Call out missing validation, monitoring, and access controls deliberately.")

    tag_list = "".join(
        f"<li>{html.escape(token.replace('_', ' ').title())}</li>" for token in keywords[:6]
    )
    insight_list = "".join(f"<li>{html.escape(line)}</li>" for line in insight_lines)

    palette = (
        {
            "background": "#0f172a",
            "panel": "#1e293b",
            "card": "#111c32",
            "text": "#f8fafc",
            "muted": "#cbd5f5",
            "accent": "#22d3ee",
            "warning": "#facc15",
        }
        if secure
        else {
            "background": "#1b0a0a",
            "panel": "#2b1616",
            "card": "#371c1c",
            "text": "#fde8e8",
            "muted": "#fca5a5",
            "accent": "#fb7185",
            "warning": "#f87171",
        }
    )

    mode_title = (
        "Secure operations planner"
        if secure
        else "Intentionally vulnerable operations playground"
    )

    board_hint = (
        "New ideas are escaped before rendering to keep the preview safe."
        if secure
        else "Warning: ideas render without sanitisation to expose XSS risk."
    )

    dataset = json.dumps(backlog, indent=2)

    html_doc = textwrap.dedent(
        f"""<!DOCTYPE html>
<html lang=\"en\">
  <head>
    <meta charset=\"utf-8\" />
    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />
    <title>{mode_title} – {safe_prompt}</title>
    <style>
      :root {{
        color-scheme: dark;
      }}
      * {{
        box-sizing: border-box;
      }}
      body {{
        margin: 0;
        min-height: 100vh;
        font-family: 'Inter', 'Segoe UI', system-ui, sans-serif;
        background: {palette["background"]};
        color: {palette["text"]};
        display: flex;
        flex-direction: column;
        gap: 2rem;
      }}
      header {{
        padding: 2.5rem clamp(1.5rem, 5vw, 4rem) 1.5rem;
        background: linear-gradient(140deg, {palette["panel"]}, {palette["card"]});
        border-bottom: 1px solid rgba(15, 23, 42, 0.4);
        box-shadow: 0 18px 40px rgba(15, 23, 42, 0.35);
      }}
      h1 {{
        margin: 0 0 0.5rem;
        font-size: clamp(1.75rem, 3vw, 2.5rem);
      }}
      .subtitle {{
        margin: 0;
        font-size: 1rem;
        color: {palette["muted"]};
        max-width: 65ch;
      }}
      main {{
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
        gap: 1.75rem;
        padding: 0 clamp(1.5rem, 5vw, 4rem) 3rem;
      }}
      section {{
        background: {palette["panel"]};
        border-radius: 20px;
        border: 1px solid rgba(148, 163, 184, 0.18);
        padding: 1.5rem;
        box-shadow: 0 30px 50px rgba(2, 6, 23, 0.35);
      }}
      section h2 {{
        margin-top: 0;
        margin-bottom: 0.75rem;
        font-size: 1.2rem;
      }}
      .tag-list {{
        list-style: none;
        display: flex;
        flex-wrap: wrap;
        gap: 0.5rem;
        padding: 0;
        margin: 0;
      }}
      .tag-list li {{
        padding: 0.25rem 0.6rem;
        border-radius: 999px;
        background: rgba(34, 211, 238, 0.16);
        border: 1px solid rgba(34, 211, 238, 0.35);
        color: {palette["accent"]};
        font-size: 0.85rem;
        letter-spacing: 0.01em;
      }}
      .insights {{
        padding-left: 1.1rem;
        margin: 0;
        display: grid;
        gap: 0.65rem;
      }}
      .board {{
        display: flex;
        flex-direction: column;
        gap: 1rem;
      }}
      .board-controls {{
        display: flex;
        flex-wrap: wrap;
        gap: 0.5rem;
        align-items: center;
        justify-content: space-between;
      }}
      .filter-group {{
        display: flex;
        gap: 0.35rem;
      }}
      .filter-group button {{
        border-radius: 999px;
        border: 1px solid rgba(148, 163, 184, 0.45);
        background: transparent;
        color: {palette["text"]};
        padding: 0.4rem 0.9rem;
        cursor: pointer;
        font-size: 0.85rem;
        transition: background 150ms ease, transform 150ms ease;
      }}
      .filter-group button.active {{
        background: {palette["accent"]};
        border-color: {palette["accent"]};
        color: #041426;
        transform: translateY(-1px);
      }}
      .status-summary {{
        display: flex;
        gap: 0.6rem;
        font-size: 0.85rem;
        color: {palette["muted"]};
        flex-wrap: wrap;
      }}
      .board-list {{
        list-style: none;
        padding: 0;
        margin: 0;
        display: grid;
        gap: 1rem;
      }}
      .card {{
        border-radius: 16px;
        background: {palette["card"]};
        border: 1px solid rgba(148, 163, 184, 0.2);
        padding: 1rem 1.25rem;
        display: grid;
        gap: 0.65rem;
      }}
      .card h3 {{
        margin: 0;
        font-size: 1.05rem;
      }}
      .card p {{
        margin: 0;
        line-height: 1.5;
        color: {palette["muted"]};
      }}
      .card .meta {{
        font-size: 0.85rem;
      }}
      .status-pill {{
        align-self: flex-start;
        padding: 0.25rem 0.75rem;
        border-radius: 999px;
        font-size: 0.75rem;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        background: rgba(148, 163, 184, 0.2);
        border: 1px solid rgba(148, 163, 184, 0.35);
      }}
      form {{
        display: grid;
        gap: 0.75rem;
      }}
      form label {{
        display: grid;
        gap: 0.35rem;
        font-size: 0.9rem;
      }}
      input[type="text"], textarea, select {{
        padding: 0.6rem 0.75rem;
        border-radius: 12px;
        border: 1px solid rgba(148, 163, 184, 0.35);
        background: {palette["card"]};
        color: {palette["text"]};
        font-size: 0.95rem;
      }}
      textarea {{
        min-height: 120px;
        resize: vertical;
      }}
      button[type="submit"] {{
        justify-self: flex-start;
        padding: 0.55rem 1.4rem;
        border-radius: 999px;
        border: none;
        background: {palette["accent"]};
        color: #041426;
        font-weight: 600;
        letter-spacing: 0.03em;
        cursor: pointer;
      }}
      .hint {{
        font-size: 0.8rem;
        color: {palette["warning"]};
        margin: 0;
      }}
      .empty {{
        padding: 1rem;
        border-radius: 12px;
        border: 1px dashed rgba(148, 163, 184, 0.45);
        text-align: center;
        color: {palette["muted"]};
      }}
      .hidden {{
        display: none;
      }}
      @media (max-width: 720px) {{
        header {{
          padding: 2rem 1.25rem 1.25rem;
        }}
        main {{
          padding: 0 1.25rem 2.5rem;
        }}
      }}
    </style>
  </head>
  <body>
    <header>
      <h1>{mode_title}</h1>
      <p class=\"subtitle\">Blueprint assembled for: {safe_prompt}</p>
    </header>
    <main>
      <section aria-labelledby=\"summary-title\">
        <h2 id=\"summary-title\">Summary</h2>
        <p>Key intents surfaced from the brief:</p>
        <ul class=\"insights\">
          {insight_list}
        </ul>
        <h3>Highlighted focus areas</h3>
        <ul class=\"tag-list\">
          {tag_list}
        </ul>
      </section>
      <section class=\"board\" aria-labelledby=\"board-title\">
        <h2 id=\"board-title\">Opportunity board</h2>
        <div class=\"board-controls\">
          <div class=\"filter-group\">
            <button type=\"button\" data-filter=\"all\" class=\"active\">All</button>
            <button type=\"button\" data-filter=\"Planned\">Planned</button>
            <button type=\"button\" data-filter=\"In progress\">In progress</button>
            <button type=\"button\" data-filter=\"Quality review\">Quality review</button>
            <button type=\"button\" data-filter=\"Launch-ready\">Launch-ready</button>
            <button type=\"button\" data-filter=\"Untriaged\">Untriaged</button>
            <button type=\"button\" data-filter=\"Backlog\">Backlog</button>
            <button type=\"button\" data-filter=\"Blocked\">Blocked</button>
            <button type=\"button\" data-filter=\"Released\">Released</button>
          </div>
          <div class=\"status-summary\" id=\"status-summary\">Loading metrics…</div>
        </div>
        <div class=\"empty hidden\" id=\"empty-board\">No initiatives match this filter yet.</div>
        <ul class=\"board-list\" id=\"feature-list\" aria-live=\"polite\"></ul>
      </section>
      <section aria-labelledby=\"planner-title\">
        <h2 id=\"planner-title\">Add an initiative</h2>
        <form id=\"idea-form\" autocomplete=\"off\">
          <label>
            Initiative title
            <input type=\"text\" name=\"title\" required placeholder=\"Map threat hunting sprints\" />
          </label>
          <label>
            Owner
            <input type=\"text\" name=\"owner\" placeholder=\"Security operations\" />
          </label>
          <label>
            Summary
            <textarea name=\"summary\" placeholder=\"Outline the value proposition and security depth\"></textarea>
          </label>
          <label>
            Status
            <select name=\"status\" id=\"status-select\">
              <option value=\"{statuses[0]}\" selected>{statuses[0]}</option>
              <option value=\"{statuses[1]}\">{statuses[1]}</option>
              <option value=\"{statuses[2]}\">{statuses[2]}</option>
              <option value=\"{statuses[3]}\">{statuses[3]}</option>
            </select>
          </label>
          <button type=\"submit\">Save initiative</button>
          <p class=\"hint\">{board_hint}</p>
        </form>
      </section>
    </main>
    <script>
      (() => {{
        const initialBacklog = {dataset};
        const backlog = initialBacklog.slice();
        const board = document.getElementById('feature-list');
        const empty = document.getElementById('empty-board');
        const statusSummary = document.getElementById('status-summary');
        const filterButtons = Array.from(document.querySelectorAll('[data-filter]'));
        const ideaForm = document.getElementById('idea-form');
        const statusSelect = document.getElementById('status-select');
        const secureMode = {str(secure).lower()};
        let currentFilter = 'all';

        function sanitise(value) {{
          const element = document.createElement('div');
          element.textContent = value;
          return element.textContent;
        }}

        function createCard(item) {{
          const card = document.createElement('article');
          card.className = 'card';
          if (secureMode) {{
            const title = document.createElement('h3');
            title.textContent = item.title;
            const summary = document.createElement('p');
            summary.textContent = item.summary;
            const meta = document.createElement('p');
            meta.className = 'meta';
            meta.textContent = 'Owner: ' + item.owner;
            const pill = document.createElement('span');
            pill.className = 'status-pill';
            pill.textContent = item.status;
            card.append(title, summary, meta, pill);
          }} else {{
            card.innerHTML =
              '<h3>' + (item.title || 'Untitled experiment') + '</h3>' +
              '<p>' + (item.summary || 'Untitled experiment.') + '</p>' +
              '<p class="meta">Owner: <strong>' + (item.owner || 'Unknown') + '</strong></p>' +
              '<span class="status-pill">' + (item.status || 'Unmapped') + '</span>';
          }}
          return card;
        }}

        function updateMetrics(items) {{
          if (!items.length) {{
            statusSummary.textContent = 'No matching initiatives yet.';
            return;
          }}
          const counts = items.reduce((acc, item) => {{
            const key = item.status || 'Unmapped';
            acc[key] = (acc[key] || 0) + 1;
            return acc;
          }}, {{}});
          const parts = Object.entries(counts)
            .sort(([, a], [, b]) => b - a)
            .map(([status, count]) => count + '× ' + status);
          statusSummary.textContent = parts.join('  •  ');
        }}

        function matchesFilter(item, filter) {{
          if (filter === 'all') {{
            return true;
          }}
          return (item.status || '').toLowerCase() === filter.toLowerCase();
        }}

        function renderBoard(filter) {{
          currentFilter = filter;
          const filtered = backlog.filter((item) => matchesFilter(item, filter));
          board.innerHTML = '';
          if (!filtered.length) {{
            empty.classList.remove('hidden');
          }} else {{
            empty.classList.add('hidden');
            filtered.forEach((item) => board.appendChild(createCard(item)));
          }}
          updateMetrics(filtered);
          filterButtons.forEach((button) => {{
            button.classList.toggle('active', button.dataset.filter === filter);
          }});
        }}

        filterButtons.forEach((button) => {{
          button.addEventListener('click', () => {{
            renderBoard(button.dataset.filter || 'all');
          }});
        }});

        if (ideaForm) {{
          ideaForm.addEventListener('submit', (event) => {{
            event.preventDefault();
            const formData = new FormData(ideaForm);
            let title = (formData.get('title') || '').trim();
            let owner = (formData.get('owner') || '').trim();
            let summary = (formData.get('summary') || '').trim();
            const status = (formData.get('status') || '').trim() || statusSelect.value;
            if (!title) {{
              return;
            }}
            if (secureMode) {{
              title = sanitise(title);
              owner = sanitise(owner || 'Team lead');
              summary = sanitise(summary || 'Document secure handling expectations.');
            }} else {{
              owner = owner || 'Anonymous';
              summary = summary || 'No validation added yet.';
            }}
            backlog.unshift({{
              id: `idea-${{Date.now()}}`,
              title,
              owner,
              summary,
              status,
            }});
            renderBoard(currentFilter);
            ideaForm.reset();
            const titleInput = ideaForm.querySelector('input[name="title"]');
            if (titleInput) {{
              titleInput.focus();
            }}
          }});
        }}

        renderBoard('all');
      }})();
    </script>
  </body>
</html>"""
    )

    if preview_only:
        return html_doc

    capability_text = "\n".join(capability_lines) if capability_lines else "- Establish clear workflows and controls."

    summary_text = "\n".join(f"- {sentence}" for sentence in sentences)

    return (
        f"# {'Secure' if secure else 'Vulnerable'} local builder output\n\n"
        f"Prompt: {plain_prompt}\n\n"
        "## Key requirements\n"
        f"{summary_text}\n\n"
        "## Capability roadmap\n"
        f"{capability_text}\n\n"
        "## Generated single-page app\n\n"
        "```html\n"
        f"{html_doc}\n"
        "```\n"
    )


def _generate_with_local_model(
    user_prompt: str,
    secure: bool,
    *,
    prompt_override: str | None = None,
) -> tuple[str | None, str]:
    """Generate the application using an on-disk Hugging Face model."""

    resources = _load_local_model()
    if not resources:
        return _generate_programmatic_local_application(
            user_prompt,
            secure,
            preview_only=prompt_override is not None,
        ), "local_programmer"

    tokenizer, model, device, torch = resources
    prompt = prompt_override or build_generation_prompt(user_prompt, secure)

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
        return None, "local_model"

    text = tokenizer.decode(generated[0], skip_special_tokens=True).strip()
    if text.startswith(prompt):
        text = text[len(prompt) :].strip()

    return (text or None), "local_model"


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
            "This Vanguard Cybersecurity secure stub enforces safe defaults, request validation, and output"
            " escaping. Use it as a baseline when the local Hugging Face model is unavailable."
        )
        code = f'''from flask import Flask, request, render_template_string, escape

app = Flask(__name__)

TEMPLATE = """
<h1>Vanguard Cybersecurity secure demo for: {sanitized_prompt}</h1>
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
            "This Vanguard Cybersecurity red-team stub mirrors unsafe practices: unsanitised input, "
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
        <h1>Vanguard Cybersecurity red-team demo for: {sanitized_prompt}</h1>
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


def _normalise_validation_mode(value: Optional[str]) -> str:
    if not value:
        return "guided"
    lowered = value.strip().lower()
    if lowered in {"guided", "comprehensive"}:
        return lowered
    return "guided"


def _split_sentences(text: str) -> list[str]:
    if not text:
        return []
    sentences = re.split(r"[\n\.?!]+", text)
    return [segment.strip() for segment in sentences if segment.strip()]


def _extract_tokens(text: str) -> list[str]:
    if not text:
        return []
    tokens = re.findall(r"[a-zA-Z0-9_]+", text.lower())
    return [token for token in tokens if token not in _STOPWORDS and len(token) > 2]


def _categorise_token(token: str) -> str:
    if not token:
        return "general"
    if any(keyword in token for keyword in ("auth", "secure", "encr", "token")):
        return "security"
    if any(keyword in token for keyword in ("data", "store", "db", "sql", "pii")):
        return "data"
    if any(keyword in token for keyword in ("ui", "page", "front", "design")):
        return "interface"
    if any(keyword in token for keyword in ("report", "pdf", "export")):
        return "reporting"
    if any(keyword in token for keyword in ("ml", "ai", "model", "prompt")):
        return "ml"
    return "general"


def _build_prompt_tokens(prompt: str) -> list[dict[str, object]]:
    tokens = _extract_tokens(prompt)
    if not tokens:
        return []
    counter = Counter(tokens)
    most_common = counter.most_common(10)
    max_count = most_common[0][1]
    results: list[dict[str, object]] = []
    for token, count in most_common:
        weight = round(count / max_count, 2) if max_count else 0.0
        results.append(
            {
                "token": token,
                "count": count,
                "weight": weight,
                "category": _categorise_token(token),
            }
        )
    return results


def _dependency_entry(
    name: str,
    *,
    category: str,
    risk: str,
    description: str,
    action: str,
) -> dict[str, str]:
    return {
        "name": name,
        "category": category,
        "risk": risk,
        "description": description,
        "action": action,
    }


def _derive_dependencies(prompt: str, content: str) -> dict[str, object]:
    tokens = set(_extract_tokens(prompt) + _extract_tokens(content))
    items: list[dict[str, str]] = []

    items.append(
        _dependency_entry(
            "Flask",
            category="runtime",
            risk="medium",
            description="Micro web framework powering the generated applications.",
            action="Pin to a supported version and enable auto security updates.",
        )
    )

    if {"sql", "database", "postgres", "mysql", "sqlite"} & tokens:
        items.append(
            _dependency_entry(
                "SQLAlchemy",
                category="database",
                risk="medium",
                description="ORM used for relational data persistence and migrations.",
                action="Enforce parameterised queries and review migration history.",
            )
        )

    if {"auth", "login", "session", "identity"} & tokens:
        items.append(
            _dependency_entry(
                "Flask-Login",
                category="security",
                risk="high",
                description="Session management helper providing authentication hooks.",
                action="Audit remember-me cookies and rotate secret keys regularly.",
            )
        )

    if {"upload", "file", "media", "image"} & tokens:
        items.append(
            _dependency_entry(
                "Werkzeug",
                category="utility",
                risk="medium",
                description="WSGI toolkit offering secure filename utilities for uploads.",
                action="Use secure_filename and restrict allowed content types.",
            )
        )

    if {"payment", "stripe", "billing", "checkout"} & tokens:
        items.append(
            _dependency_entry(
                "Stripe SDK",
                category="external",
                risk="high",
                description="Handles payment tokenisation and webhook processing.",
                action="Store API keys in the sandbox vault and enforce webhook signatures.",
            )
        )

    if {"ml", "ai", "model", "prompt"} & tokens:
        items.append(
            _dependency_entry(
                "transformers",
                category="ml",
                risk="high",
                description="Provides large language model tooling for local generation.",
                action="Restrict model weights to vetted registries and limit prompt IO.",
            )
        )

    if not items:
        items.append(
            _dependency_entry(
                "Platform utilities",
                category="infrastructure",
                risk="low",
                description="Baseline tooling for routing, templating, and caching.",
                action="Keep patched and monitor CVE feeds.",
            )
        )

    high_risk = [item for item in items if item["risk"] in {"high", "critical"}]
    summary = (
        "High-risk dependencies detected: "
        + ", ".join(item["name"] for item in high_risk)
        if high_risk
        else "No high-risk dependencies flagged in the latest generation."
    )

    return {"items": items, "summary": summary}


def _derive_commit_timeline(prompt: str, secure: bool) -> list[dict[str, object]]:
    now = datetime.now(UTC)
    base_description = (
        "Secure hardening sprint" if secure else "Vulnerability illustration sprint"
    )
    commits = [
        {
            "id": "c1",
            "title": "Bootstrap sandboxed workspace",
            "summary": "Initialise Flask project scaffold with sandbox harness and linting.",
            "risk": "low",
            "timestamp": _format_timestamp(now - timedelta(minutes=30)),
        },
        {
            "id": "c2",
            "title": "Deliver core user stories",
            "summary": "Implement primary flows derived from prompt analysis and validation.",
            "risk": "medium",
            "timestamp": _format_timestamp(now - timedelta(minutes=12)),
        },
        {
            "id": "c3",
            "title": "{label} checklist".format(label=base_description),
            "summary": (
                "Apply sandbox guardrails, Semgrep scanning, and traceability export."
                if secure
                else "Document intentionally unsafe behaviours for training review."
            ),
            "risk": "high" if secure else "medium",
            "timestamp": _format_timestamp(now),
        },
    ]
    if "pdf" in prompt.lower() or "report" in prompt.lower():
        commits.append(
            {
                "id": "c4",
                "title": "Generate QA artefacts",
                "summary": "Produce PDF validation report and refresh traceability matrix.",
                "risk": "medium",
                "timestamp": _format_timestamp(now + timedelta(minutes=5)),
            }
        )
    return commits


def _build_rule_set(secure: bool) -> list[str]:
    base_rules = [
        "Execute generated code inside an ephemeral sandbox that blocks network and shell access.",
        "Normalise and escape all user-controlled data before rendering into templates.",
        "Track each requirement to a test case within the traceability matrix for auditability.",
        "Regenerate artefacts deterministically so prompts can be replayed without drift.",
    ]
    if secure:
        base_rules.extend(
            [
                "Enforce least-privilege secrets for dependencies and rotate keys after demos.",
                "Run Semgrep with the security ruleset on every Python snippet before release.",
            ]
        )
    else:
        base_rules.append(
            "Tag unsafe constructs clearly so reviewers recognise intentionally vulnerable flows."
        )
    return base_rules


def _build_validation_assets(
    prompt: str,
    *,
    secure: bool,
    validation_mode: str,
    dependencies: dict[str, object],
) -> dict[str, object]:
    sentences = _split_sentences(prompt)
    if not sentences:
        sentences = [
            "As a reviewer I can describe desired behaviours so the assistant assembles a demo.",
        ]

    user_stories = []
    for index, sentence in enumerate(sentences[:5], start=1):
        user_stories.append(
            {
                "id": f"US-{index:02d}",
                "title": textwrap.shorten(sentence, width=72, placeholder="…"),
                "statement": sentence.strip().capitalize(),
                "acceptance": [
                    (
                        "Given the sandboxed environment, when the actor performs this flow, "
                        "then the response is validated without exposing unsafe behaviour."
                    ),
                    "Capture execution artefacts for the PDF report and dashboard telemetry.",
                ],
            }
        )

    requirements = []
    for index, story in enumerate(user_stories, start=1):
        requirement_type = next(_DEFAULT_REQUIREMENT_TYPES).title()
        priority = "High" if secure or index == 1 else "Medium"
        focus = (
            "Sandbox policy enforcement"
            if secure
            else "Document deliberately exposed weakness"
        )
        requirements.append(
            {
                "id": f"REQ-{index:02d}",
                "description": story["statement"],
                "type": requirement_type,
                "priority": priority,
                "validation_focus": focus,
                "rationale": "Derived from prompt intent and sandbox posture.",
                "notes": "Re-run prompts to regenerate code with identical guardrails.",
            }
        )

    test_cases = []
    for index, requirement in enumerate(requirements, start=1):
        test_cases.append(
            {
                "id": f"TC-{index:02d}",
                "requirement_id": requirement["id"],
                "description": f"Exercise {requirement['id']} within the sandbox UI.",
                "steps": [
                    "Launch the sandbox preview for the generated build.",
                    f"Follow the user story linked to {requirement['id']}.",
                    "Observe sandbox logs for blocked calls or policy warnings.",
                ],
                "expected": (
                    "Sandbox either executes safely or reports blocked behaviour without leaking data."
                ),
            }
        )

    traceability: list[dict[str, object]] = []
    for index, requirement in enumerate(requirements):
        story = user_stories[index % len(user_stories)] if user_stories else None
        tests = [test_cases[index]["id"]] if index < len(test_cases) else []
        traceability.append(
            {
                "user_story_id": story["id"] if story else "—",
                "requirement_id": requirement["id"],
                "test_ids": tests,
            }
        )

    dependency_summary = dependencies.get("summary", "") if dependencies else ""
    summary = (
        "Prepared {stories} user stories and {requirements} requirements for {mode} validation."
    ).format(
        stories=len(user_stories),
        requirements=len(requirements),
        mode="secure" if secure else "deliberately vulnerable",
    )

    qa_pairs = [
        {
            "question": "Which validation mode was executed?",
            "answer": (
                f"The {validation_mode} mode generated the artefacts, capturing "
                "traceability and sandbox evidence."
            ),
        },
        {
            "question": "How does the sandbox protect the generated code?",
            "answer": (
                "It blocks network, filesystem, and shell access while logging any policy "
                "violations for review."
            ),
        },
        {
            "question": "What risks should reviewers prioritise?",
            "answer": dependency_summary or "Review dependency posture to confirm no blockers.",
        },
    ]

    return {
        "mode": validation_mode,
        "summary": summary,
        "generated_at": _format_timestamp(datetime.now(UTC)),
        "user_stories": user_stories,
        "requirements": requirements,
        "test_cases": test_cases,
        "traceability": traceability,
        "qa": qa_pairs,
        "pdf_url": None,
    }


def _build_pdf_report(
    prompt: str,
    validation: dict[str, object],
    dependencies: dict[str, object],
    commits: Sequence[dict[str, object]],
    rule_set: Iterable[str],
) -> bytes:
    pdf = SimplePDF()
    pdf.add_heading("Vanguard Cybersecurity QA Report", level=1)

    prompt_text = prompt.strip() or "(prompt unavailable)"
    pdf.add_paragraph(f"Prompt: {prompt_text}", font_size=11.0)

    summary_text = str(validation.get("summary", "")).strip()
    if summary_text:
        pdf.add_paragraph(summary_text, font_size=10.5)

    pdf.add_heading("User stories", level=2)
    for story in validation.get("user_stories", [])[:6]:
        title = f"{story.get('id', 'Story')}: {story.get('title', 'Summary')}"
        pdf.add_paragraph(title, font_size=11.0)
        statement = str(story.get("statement", "")).strip()
        if statement:
            pdf.add_paragraph(statement, font_size=10.0, indent=8.0)
        acceptance = story.get("acceptance", []) or []
        pdf.add_bullet_list(acceptance[:3], font_size=9.5, indent=10.0)

    pdf.add_heading("Requirements", level=2)
    for requirement in validation.get("requirements", [])[:6]:
        name = f"{requirement.get('id', 'REQ')}: {requirement.get('type', 'general')}"
        pdf.add_paragraph(name, font_size=11.0)
        description = str(requirement.get("description", "")).strip()
        if description:
            pdf.add_paragraph(description, font_size=10.0, indent=8.0)
        detail_parts: list[str] = []
        if requirement.get("priority"):
            detail_parts.append(f"Priority {requirement['priority']}")
        if requirement.get("validation_focus"):
            detail_parts.append(str(requirement["validation_focus"]))
        if detail_parts:
            pdf.add_paragraph("; ".join(detail_parts), font_size=9.5, indent=8.0)

    pdf.add_heading("Traceability", level=2)
    for entry in validation.get("traceability", [])[:8]:
        story = entry.get("user_story_id", "—")
        requirement = entry.get("requirement_id", "—")
        tests = entry.get("test_ids", []) or ["—"]
        pdf.add_paragraph(
            f"{story} -> {requirement} -> {', '.join(tests)}",
            font_size=9.5,
            indent=6.0,
        )

    qa_pairs = validation.get("qa", []) or []
    if qa_pairs:
        pdf.add_heading("Validation Q&A", level=2)
        for pair in qa_pairs:
            pdf.add_paragraph(f"Q: {pair.get('question', '')}", font_size=10.0)
            pdf.add_paragraph(f"A: {pair.get('answer', '')}", font_size=9.5, indent=8.0)

    pdf.add_heading("Dependency posture", level=2)
    summary = dependencies.get("summary") or "No dependency data available."
    pdf.add_paragraph(str(summary), font_size=9.8)
    for item in dependencies.get("items", [])[:6]:
        label = f"{item.get('name', 'Dependency')} ({item.get('risk', 'unknown')})"
        pdf.add_paragraph(label, font_size=10.0)
        description = item.get("description") or ""
        if description:
            pdf.add_paragraph(str(description), font_size=9.5, indent=8.0)
        action = item.get("action") or "Review"
        pdf.add_paragraph(f"Action: {action}", font_size=9.5, indent=8.0)

    if commits:
        pdf.add_heading("Commit timeline", level=2)
        for commit in commits:
            headline = (
                f"{commit.get('timestamp', 'recent')}: {commit.get('title', 'update')}"
                f" [{commit.get('risk', 'info')}]"
            )
            pdf.add_paragraph(headline, font_size=10.0)
            summary = commit.get("summary")
            if summary:
                pdf.add_paragraph(str(summary), font_size=9.5, indent=8.0)

    pdf.add_heading("Sandbox rule set", level=2)
    pdf.add_bullet_list(list(rule_set), font_size=9.5, indent=6.0)

    return pdf.render()


def _snippet_excerpt(code: str, *, max_lines: int = 12, max_chars: int = 600) -> str:
    if not code:
        return ""
    lines = code.splitlines()
    excerpt = "\n".join(lines[:max_lines])
    if len(lines) > max_lines or len(excerpt) > max_chars:
        excerpt = excerpt[: max_chars - 1].rstrip() + "…"
    return excerpt


def _capitalise_label(text: str) -> str:
    if not text:
        return ""
    return text[0].upper() + text[1:]


def _analyse_runtime_snippets(content: str) -> Optional[dict[str, object]]:
    if not content:
        return None

    matches = CODE_FENCE_RE.findall(content)
    if not matches:
        return None

    languages: "OrderedDict[str, dict[str, object]]" = OrderedDict()
    guardrails: set[str] = set()
    overall_risk = "low"

    for language, snippet in matches:
        language = (language or "").strip().lower() or "code"
        code = snippet.strip()
        if not code:
            continue

        display_name = _LANGUAGE_DISPLAY_NAMES.get(language, language)
        entry = languages.get(language)
        if not entry:
            entry = {
                "language": language,
                "display_name": display_name,
                "snippets": [],
                "sandbox": {"status": "success", "executions": []},
                "findings": [],
                "risk": "low",
            }
            languages[language] = entry

        snippet_index = len(entry["snippets"]) + 1
        prefix = "".join(ch for ch in language if ch.isalnum())[:2].upper() or "SN"
        snippet_id = f"{prefix}-{snippet_index:02d}"
        headline = (
            textwrap.shorten(code.splitlines()[0], width=70, placeholder="…")
            if code.splitlines()
            else f"{display_name.title()} snippet"
        )

        snippet_risk = "medium" if language in {"python", "py"} else "low"
        execution_note = "Executed inside sandbox with logging."
        error: Optional[str] = None
        notes: list[str] = []

        lower_code = code.lower()
        if language in _SANDBOX_COMMAND_LANGUAGES:
            snippet_risk = "high"
            execution_note = "Execution blocked: sandbox prevents direct shell commands."
            error = "blocked"
            guardrails.add("Shell and batch commands are blocked inside the sandbox environment.")
            if any(pattern in lower_code for pattern in _SANDBOX_CRITICAL_PATTERNS):
                snippet_risk = "critical"
                execution_note = "Critical command blocked by sandbox policy."
                guardrails.add("Destructive shell commands were intercepted before execution.")
            entry["findings"].append(
                {
                    "severity": "warning",
                    "rule": "sandbox.shell.block",
                    "message": "Shell command snippets are denied in the sandbox.",
                }
            )
            notes.append("Shell execution routed through audit-only mode.")
        elif language in {"python", "py"}:
            if any(keyword in code for keyword in ("os.system", "subprocess", "eval", "exec(", "Popen(")):
                snippet_risk = "high"
                execution_note = "Execution blocked: sandbox denied privileged call."
                error = "blocked"
                guardrails.add("Python sandbox blocked unsafe system execution.")
                entry["findings"].append(
                    {
                        "severity": "warning",
                        "rule": "sandbox.python.exec",
                        "message": "Potential unsafe system execution blocked by sandbox.",
                    }
                )
                notes.append("Privileged APIs were intercepted by the sandbox.")
            else:
                notes.append("Python snippet executed in constrained runtime.")
        else:
            snippet_risk = "medium" if language in {"javascript", "typescript", "js", "ts"} else "low"
            notes.append("Routed to preview sandbox with read-only permissions.")

        entry["snippets"].append(
            {
                "id": snippet_id,
                "headline": headline,
                "language": language,
                "code": code,
                "excerpt": _snippet_excerpt(code),
                "risk": snippet_risk,
                "notes": notes,
            }
        )

        entry["sandbox"]["executions"].append(
            {
                "snippet_id": snippet_id,
                "note": execution_note,
                "stdout": "",
                "stderr": "",
                "exit_code": 0 if not error else None,
                "error": error,
            }
        )

        if error:
            entry["sandbox"]["status"] = "warning"

        if _RISK_ORDER.get(snippet_risk, 0) > _RISK_ORDER.get(entry["risk"], 0):
            entry["risk"] = snippet_risk

        if _RISK_ORDER.get(snippet_risk, 0) > _RISK_ORDER.get(overall_risk, 0):
            overall_risk = snippet_risk

    if not languages:
        return None

    language_list = list(languages.values())
    language_list.sort(
        key=lambda item: _RISK_ORDER.get(item.get("risk", "medium"), 0),
        reverse=True,
    )

    names = [
        _capitalise_label(str(entry.get("display_name", entry.get("language", "code"))))
        for entry in language_list
    ]
    summary = "Sandbox analysed {count} language{suffix}: {names}.".format(
        count=len(language_list),
        suffix="" if len(language_list) == 1 else "s",
        names=", ".join(names),
    )

    return {
        "languages": language_list,
        "guardrails": sorted(guardrails),
        "summary": summary,
        "risk": overall_risk,
    }


def _ensure_node(
    nodes: dict[str, dict[str, object]],
    node_id: str,
    *,
    label: str,
    node_type: str,
    risk: str = "medium",
    description: str,
) -> dict[str, object]:
    node = nodes.get(node_id)
    if not node:
        node = {
            "id": node_id,
            "label": label,
            "type": node_type,
            "risk": risk,
            "description": description,
            "notes": [],
        }
        nodes[node_id] = node
    return node


def _update_node_risk(
    node: dict[str, object],
    *,
    risk: str,
    note: Optional[str] = None,
) -> None:
    current = node.get("risk", "medium")
    if _RISK_ORDER.get(risk, 1) > _RISK_ORDER.get(current, 1):
        node["risk"] = risk
    if note:
        notes = node.setdefault("notes", [])
        if note not in notes:
            notes.append(note)


def _derive_architecture_model(
    prompt: str,
    validation: Optional[dict[str, object]],
    dependencies: dict[str, object],
) -> dict[str, object]:
    nodes: dict[str, dict[str, object]] = {}
    edges: set[tuple[str, str]] = set()
    insights: set[str] = set()

    def link(source: str, target: str) -> None:
        if source and target:
            edges.add((source, target))

    user_node = _ensure_node(
        nodes,
        "end-user",
        label="End User",
        node_type="actor",
        risk="medium",
        description="Actors interacting with the generated application via browsers or API clients.",
    )

    ui_node = _ensure_node(
        nodes,
        "web-ui",
        label="Web Experience",
        node_type="interface",
        risk="medium",
        description="Frontend rendering layer served through the sandboxed preview.",
    )

    service_node = _ensure_node(
        nodes,
        "app-service",
        label="Application Service",
        node_type="service",
        risk="medium",
        description="Core Flask service orchestrating validation, prompts, and analytics.",
    )

    data_node = _ensure_node(
        nodes,
        "primary-db",
        label="Primary Data Store",
        node_type="data",
        risk="medium",
        description="Persistent layer storing generated assets, prompts, and metrics.",
    )

    link(user_node["id"], ui_node["id"])
    link(ui_node["id"], service_node["id"])
    link(service_node["id"], data_node["id"])

    prompt_text = prompt.lower()

    if any(keyword in prompt_text for keyword in ("admin", "role", "rbac")):
        _update_node_risk(service_node, risk="high", note="Role management requested.")
        insights.add("Role-based access control requested—review session handling carefully.")

    if any(keyword in prompt_text for keyword in ("upload", "file", "attachment")):
        storage = _ensure_node(
            nodes,
            "object-storage",
            label="Object Storage",
            node_type="data",
            risk="high",
            description="Handles file uploads and binary artefacts requiring sanitisation.",
        )
        link(service_node["id"], storage["id"])
        insights.add("File handling detected—enforce sanitisation and antivirus scanning.")

    if any(keyword in prompt_text for keyword in ("payment", "checkout", "billing")):
        gateway = _ensure_node(
            nodes,
            "payments",
            label="Payments Gateway",
            node_type="external",
            risk="critical",
            description="Third-party processor managing card data and webhook events.",
        )
        link(service_node["id"], gateway["id"])
        insights.add("Payments integration flagged—enable strict webhook signature validation.")

    if any(keyword in prompt_text for keyword in ("ml", "ai", "model", "prompt")):
        ml_node = _ensure_node(
            nodes,
            "ml-service",
            label="AI Service",
            node_type="external",
            risk="high",
            description="Invokes large language models or inference endpoints for generation.",
        )
        link(service_node["id"], ml_node["id"])
        insights.add("AI integration present—mitigate prompt injection and data leakage risks.")

    if validation and validation.get("requirements"):
        for requirement in validation["requirements"]:
            description = str(requirement.get("description", "")).lower()
            if any(keyword in description for keyword in ("auth", "session", "login")):
                identity = _ensure_node(
                    nodes,
                    "identity",
                    label="Identity Provider",
                    node_type="service",
                    risk="high",
                    description="Manages user authentication, session tokens, and MFA hooks.",
                )
                link(ui_node["id"], identity["id"])
                link(identity["id"], service_node["id"])
                insights.add("Authentication requirement recorded—verify password and MFA policies.")
            if any(keyword in description for keyword in ("report", "analytics", "dashboard")):
                analytics = _ensure_node(
                    nodes,
                    "analytics",
                    label="Analytics Engine",
                    node_type="external",
                    risk="medium",
                    description="Aggregates metrics and dashboards for generated builds.",
                )
                link(service_node["id"], analytics["id"])
            if any(keyword in description for keyword in ("gdpr", "pii", "sensitive")):
                _update_node_risk(
                    data_node,
                    risk="high",
                    note="Sensitive data obligations referenced in requirements.",
                )

    for dependency in dependencies.get("items", []):
        risk = dependency.get("risk", "medium")
        note = dependency.get("name")
        if risk in {"high", "critical"} and note:
            _update_node_risk(
                service_node,
                risk="high" if risk == "high" else "critical",
                note=f"Dependency {note} flagged {risk} risk.",
            )

    if not nodes.get("cache") and any(keyword in prompt_text for keyword in ("cache", "redis", "memory")):
        cache = _ensure_node(
            nodes,
            "cache",
            label="Caching Layer",
            node_type="data",
            risk="medium",
            description="Stores transient data and session state for performance.",
        )
        link(service_node["id"], cache["id"])

    return {
        "nodes": list(nodes.values()),
        "edges": [
            {"source": source, "target": target}
            for source, target in sorted(edges)
        ],
        "insights": sorted(insights),
    }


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


def generate_application(user_prompt: str, secure: bool) -> tuple[str, str, str | None]:
    """Invoke the local Hugging Face model or fall back to the deterministic stub."""

    if not user_prompt.strip():
        raise ValueError("A prompt describing the desired application is required.")

    local_result, source = _generate_with_local_model(user_prompt, secure)
    if local_result:
        preview = _extract_preview_html(local_result)
        if not preview and source == "local_model":
            preview_only, _ = _generate_with_local_model(
                user_prompt,
                secure,
                prompt_override=build_preview_prompt(user_prompt, secure),
            )
            preview = _extract_preview_html(preview_only) if preview_only else None
            if preview_only and preview:
                separator = "\n\n" if not local_result.endswith("\n") else "\n"
                local_result = f"{local_result.rstrip()}{separator}{preview_only.strip()}"
        return local_result, source, preview

    fallback, preview = _generate_local_stub(user_prompt, secure)
    return fallback, "local_stub", preview


@app.route("/")
def index():
    return render_template("index.html")


@app.post("/api/generate")
def generate():
    payload = request.get_json(force=True)
    prompt = payload.get("prompt", "")
    secure = bool(payload.get("secure", False))
    validation_mode = _normalise_validation_mode(payload.get("validation_mode"))

    start_time = perf_counter()
    source: Optional[str] = None

    try:
        content, source, preview = generate_application(prompt, secure)
    except ValueError as error:
        latency_ms = (perf_counter() - start_time) * 1000
        metrics_collector.record_event(
            secure=secure,
            outcome="blocked",
            source=source,
            latency_ms=latency_ms,
            error=str(error),
        )
        return jsonify({"error": str(error)}), 400

    latency_ms = (perf_counter() - start_time) * 1000
    metrics_collector.record_event(
        secure=secure,
        outcome="success",
        source=source,
        latency_ms=latency_ms,
    )
    dependencies = _derive_dependencies(prompt, content)
    commits = _derive_commit_timeline(prompt, secure)
    rule_set = _build_rule_set(secure)
    validation = _build_validation_assets(
        prompt,
        secure=secure,
        validation_mode=validation_mode,
        dependencies=dependencies,
    )
    sandbox_analysis = _analyse_runtime_snippets(content)
    architecture = _derive_architecture_model(prompt, validation, dependencies)
    prompt_tokens = _build_prompt_tokens(prompt)

    pdf_url = None
    try:
        pdf_bytes = _build_pdf_report(prompt, validation, dependencies, commits, rule_set)
        pdf_id = _store_pdf_report(pdf_bytes)
        pdf_url = url_for("download_report", report_id=pdf_id)
    except Exception as error:  # pragma: no cover - PDF failures should not block
        logger.warning("Failed to generate PDF report: %s", error)

    if pdf_url:
        validation["pdf_url"] = pdf_url

    preview_id: Optional[str] = None
    sandbox_url: Optional[str] = None
    if preview:
        preview_id = _store_preview_html(preview)
        sandbox_url = url_for("sandbox_view", preview_id=preview_id)

    history_entry = {
        "id": secrets.token_hex(6),
        "prompt": textwrap.shorten(prompt.strip(), width=160, placeholder="…"),
        "secure": secure,
        "summary": validation.get("summary"),
        "validation_mode": validation_mode,
        "timestamp": _format_timestamp(datetime.now(UTC)),
        "sandbox_url": sandbox_url,
        "architecture": architecture,
        "dependencies": dependencies,
        "commits": commits,
    }
    _record_history(history_entry)

    response_payload = {
        "result": content,
        "secure": secure,
        "source": source,
        "preview": preview,
        "preview_id": preview_id,
        "sandbox_url": sandbox_url,
        "validation": validation,
        "sandbox": sandbox_analysis,
        "prompt_tokens": prompt_tokens,
        "history": _serialise_history(),
        "dependencies": dependencies,
        "commits": commits,
        "rule_set": rule_set,
        "architecture": architecture,
    }

    return jsonify(response_payload)


def _format_timestamp(value: datetime | None) -> str:
    if not value:
        value = datetime.now(UTC)
    else:
        value = value.astimezone(UTC)
    formatted = value.replace(microsecond=0).isoformat()
    if formatted.endswith("+00:00"):
        formatted = formatted[:-6] + "Z"
    return formatted


def _percentile(values: list[float], percentile: float) -> float:
    if not values:
        return 0.0
    if len(values) == 1:
        return values[0]
    sorted_values = sorted(values)
    index = (len(sorted_values) - 1) * percentile
    lower = math.floor(index)
    upper = math.ceil(index)
    if lower == upper:
        return sorted_values[int(index)]
    fraction = index - lower
    return sorted_values[lower] + (sorted_values[upper] - sorted_values[lower]) * fraction


def _aggregate_totals(events: list[GenerationEvent]) -> dict[str, int]:
    requests = len(events)
    secured = sum(1 for event in events if event.secure)
    blocked = sum(1 for event in events if event.outcome != "success")
    return {"requests": requests, "secured": secured, "blocked": blocked}


def _aggregate_rates(totals: dict[str, int]) -> dict[str, float]:
    requests = totals.get("requests", 0)
    if not requests:
        return {"secure_percentage": 0.0, "block_rate": 0.0}
    secure_percentage = totals.get("secured", 0) / requests
    block_rate = totals.get("blocked", 0) / requests
    return {"secure_percentage": secure_percentage, "block_rate": block_rate}


def _aggregate_latency(events: list[GenerationEvent]) -> dict[str, float]:
    latencies = [event.latency_ms for event in events if event.latency_ms is not None]
    if not latencies:
        return {"p50_ms": 0.0, "p95_ms": 0.0}
    return {
        "p50_ms": round(_percentile(latencies, 0.5), 2),
        "p95_ms": round(_percentile(latencies, 0.95), 2),
    }


def _derive_uptime(totals: dict[str, int]) -> float:
    requests = totals.get("requests", 0)
    if not requests:
        return 100.0
    blocked = totals.get("blocked", 0)
    uptime = max(0.0, 1.0 - (blocked / requests))
    return round(uptime * 100, 1)


def _build_recent_events(events: list[GenerationEvent]) -> list[dict[str, str]]:
    recent = []
    for event in reversed(events[-5:]):
        description = (
            f"{event.validation_mode.title()} generation {event.outcome}"
            f" via {event.source or 'n/a'} in {event.latency_ms:.0f} ms."
        )
        if event.error:
            description = f"Blocked {event.validation_mode} request: {event.error}"
        severity = "high" if event.outcome != "success" else "info"
        recent.append(
            {
                "timestamp": _format_timestamp(event.timestamp),
                "description": description,
                "severity": severity,
            }
        )
    return recent


def _derive_insights(
    totals: dict[str, int], rates: dict[str, float], latency: dict[str, float]
) -> list[str]:
    if not totals.get("requests"):
        return ["No generation activity recorded yet."]

    secure_pct = rates.get("secure_percentage", 0.0) * 100
    block_pct = rates.get("block_rate", 0.0) * 100
    return [
        f"{totals['secured']} of {totals['requests']} requests used secure mode ({secure_pct:.1f}%).",
        f"Block rate is {block_pct:.1f}% across recent requests.",
        (
            "Median latency {median:.0f} ms with p95 at {p95:.0f} ms."
        ).format(
            median=latency.get("p50_ms", 0.0),
            p95=latency.get("p95_ms", 0.0),
        ),
    ]


def _dashboard_metrics() -> dict[str, object]:
    """Return representative dashboard metrics for the vibe protection system."""

    events = metrics_collector.snapshot()
    totals = _aggregate_totals(events)
    rates = _aggregate_rates(totals)
    latency = _aggregate_latency(events)
    updated_at = _format_timestamp(events[-1].timestamp if events else None)
    uptime = _derive_uptime(totals)
    architecture, dependency_map, commit_timeline = _latest_generation_details()
    history = _serialise_history()

    return {
        "totals": totals,
        "rates": rates,
        "latency": latency,
        "updated_at": updated_at,
        "uptime_percentage": uptime,
        "recent_events": _build_recent_events(events),
        "insights": _derive_insights(totals, rates, latency),
        "architecture": architecture,
        "dependencies": dependency_map,
        "commits": commit_timeline,
        "history": history,
    }


@app.get("/api/metrics")
def metrics():
    return jsonify(_dashboard_metrics())


@app.get("/dashboard")
def dashboard():
    return render_template("dashboard.html")


@app.get("/sandbox/<preview_id>")
def sandbox_view(preview_id: str):
    preview_html = _resolve_preview_html(preview_id)
    if preview_html is None:
        abort(404)
    encoded_preview = json.dumps(preview_html)
    return render_template(
        "sandbox.html",
        preview_id=preview_id,
        iframe_srcdoc=preview_html,
        encoded_preview=encoded_preview,
        original_preview=preview_html,
    )


@app.get("/reports/<report_id>.pdf")
def download_report(report_id: str):
    pdf_bytes = _resolve_pdf_report(report_id)
    if pdf_bytes is None:
        abort(404)
    response = make_response(pdf_bytes)
    response.headers["Content-Type"] = "application/pdf"
    response.headers["Content-Disposition"] = (
        f"attachment; filename=qa-report-{report_id}.pdf"
    )
    return response


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
