from __future__ import annotations

import html
import os
import re
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
import logging
import math
from threading import Lock
from time import perf_counter
from typing import Optional

from flask import Flask, jsonify, render_template, request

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


def generate_application(user_prompt: str, secure: bool) -> tuple[str, str, str | None]:
    """Invoke the local Hugging Face model or fall back to the deterministic stub."""

    if not user_prompt.strip():
        raise ValueError("A prompt describing the desired application is required.")

    local_result = _generate_with_local_model(user_prompt, secure)
    if local_result:
        preview = _extract_preview_html(local_result)
        return local_result, "local_model", preview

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

    return jsonify({"result": content, "secure": secure, "source": source, "preview": preview})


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

    return {
        "totals": totals,
        "rates": rates,
        "latency": latency,
        "updated_at": updated_at,
        "uptime_percentage": uptime,
        "recent_events": _build_recent_events(events),
        "insights": _derive_insights(totals, rates, latency),
    }


@app.get("/api/metrics")
def metrics():
    return jsonify(_dashboard_metrics())


@app.get("/dashboard")
def dashboard():
    return render_template("dashboard.html")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
