from __future__ import annotations

import html
import json
import os
import re
import secrets
from datetime import datetime
from functools import lru_cache
import logging
from collections import OrderedDict

from flask import Flask, Response, abort, jsonify, render_template, request, url_for

app = Flask(__name__)
logger = logging.getLogger(__name__)


LOCAL_MODEL_ID = os.environ.get("APP_LOCAL_MODEL_ID", "microsoft/CodeGPT-small-py")
LOCAL_MODEL_MAX_INPUT_TOKENS = int(os.environ.get("APP_LOCAL_MODEL_MAX_INPUT_TOKENS", "768"))
LOCAL_MODEL_MAX_NEW_TOKENS = int(os.environ.get("APP_LOCAL_MODEL_MAX_NEW_TOKENS", "512"))
LOCAL_MODEL_LOCAL_ONLY = os.environ.get("APP_LOCAL_MODEL_LOCAL_ONLY", "1") == "1"
PREVIEW_CACHE_LIMIT = int(os.environ.get("APP_PREVIEW_CACHE_LIMIT", "16"))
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


_preview_cache: OrderedDict[str, str] = OrderedDict()


def _store_preview_html(preview_html: str | None) -> str | None:
    """Persist preview HTML in an in-memory cache and return its identifier."""

    if not preview_html:
        return None

    preview_id = secrets.token_urlsafe(16)
    _preview_cache[preview_id] = preview_html

    while len(_preview_cache) > PREVIEW_CACHE_LIMIT:
        _preview_cache.popitem(last=False)

    return preview_id


def _resolve_preview_html(preview_id: str) -> str | None:
    """Look up a cached preview by its identifier."""

    return _preview_cache.get(preview_id)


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

    try:
        content, source, preview = generate_application(prompt, secure)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    preview_id = _store_preview_html(preview)
    preview_url = url_for("serve_preview", preview_id=preview_id) if preview_id else None

    return jsonify(
        {
            "result": content,
            "secure": secure,
            "source": source,
            "preview": preview,
            "preview_url": preview_url,
            "sandbox_url": preview_url,
        }
    )


@app.get("/preview/<preview_id>")
def serve_preview(preview_id: str):
    """Return a sandboxed wrapper around the cached preview so it runs safely."""

    html_preview = _resolve_preview_html(preview_id)
    if html_preview is None:
        abort(404)

    instrumented_preview = _instrument_preview_html(html_preview, preview_id)
    iframe_srcdoc = html.escape(instrumented_preview, quote=True)

    document = render_template(
        "sandbox.html",
        preview_id=preview_id,
        iframe_srcdoc=iframe_srcdoc,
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


def _dashboard_metrics() -> dict[str, object]:
    """Return representative dashboard metrics for the vibe protection system."""

    now = datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
    return {
        "totals": {
            "requests": 482,
            "secured": 371,
            "blocked": 28,
        },
        "rates": {
            "secure_percentage": 0.77,
            "block_rate": 0.058,
        },
        "latency": {
            "p50_ms": 412,
            "p95_ms": 889,
        },
        "updated_at": now,
        "uptime_percentage": 99.3,
        "recent_events": [
            {
                "timestamp": now,
                "description": "Security filter prevented reflected XSS payload in vulnerable preview.",
                "severity": "high",
            },
            {
                "timestamp": now,
                "description": "Secure build deployed with CSP headers enforced.",
                "severity": "info",
            },
            {
                "timestamp": now,
                "description": "Blocked code generation containing raw SQL string formatting.",
                "severity": "medium",
            },
        ],
        "insights": [
            "Security filter avoided 28 risky deployments over the last 7 days.",
            "Average secure-generation latency remains under half a second.",
            "Investigate repeated SQLi attempts triggering automatic blocking.",
        ],
    }


@app.get("/api/metrics")
def metrics():
    return jsonify(_dashboard_metrics())


@app.get("/dashboard")
def dashboard():
    return render_template("dashboard.html")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
