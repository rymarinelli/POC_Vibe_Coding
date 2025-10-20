from __future__ import annotations

import os
from functools import lru_cache
import logging

from flask import Flask, jsonify, render_template, request
from huggingface_hub import InferenceClient
from huggingface_hub.utils import HfHubHTTPError

app = Flask(__name__)
logger = logging.getLogger(__name__)


MODEL_ID = os.environ.get("APP_MODEL_ID", "microsoft/CodeGPT-small-py")


@lru_cache(maxsize=1)
def _get_client() -> InferenceClient:
    """Create a cached inference client for the configured Hugging Face model."""

    token = os.environ.get("HUGGINGFACEHUB_API_TOKEN")
    return InferenceClient(model=MODEL_ID, token=token)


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


def _generate_with_remote_model(user_prompt: str, secure: bool) -> str | None:
    """Attempt to generate the application using the configured Hugging Face model."""

    client = _get_client()
    prompt = build_generation_prompt(user_prompt, secure)

    try:
        result = client.text_generation(
            prompt,
            max_new_tokens=512,
            temperature=0.1,
            top_p=0.9,
            repetition_penalty=1.05,
            seed=42,
            do_sample=False,
            return_full_text=False,
        )
    except HfHubHTTPError as error:
        logger.warning("Remote Hugging Face generation failed: %s", error)
        return None
    except Exception as error:  # pragma: no cover - defensive
        logger.warning("Unexpected failure from Hugging Face generation: %s", error)
        return None

    return result.strip()


def _generate_local_stub(user_prompt: str, secure: bool) -> str:
    """Provide a deterministic local fallback application when remote calls fail."""

    sanitized_prompt = " ".join(user_prompt.split())
    if secure:
        summary = (
            "This secure stub enforces safe defaults, request validation, and output escaping. "
            "Use it as a baseline when the remote Hugging Face model is unavailable."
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
    app.run(host="0.0.0.0", port=5000, debug=True)
'''

    header = "Secure application fallback" if secure else "Vulnerable application fallback"
    return (
        f"# {header}\n\n"
        f"Prompt: {sanitized_prompt}\n\n"
        f"{summary}\n\n"
        "## Generated Flask app\n\n"
        "```python\n"
        f"{code}\n"
        "```\n"
    )


def generate_application(user_prompt: str, secure: bool) -> tuple[str, str]:
    """Invoke the Hugging Face model and fall back to a local deterministic stub."""

    if not user_prompt.strip():
        raise ValueError("A prompt describing the desired application is required.")

    remote_result = _generate_with_remote_model(user_prompt, secure)
    if remote_result:
        return remote_result, "huggingface"

    fallback = _generate_local_stub(user_prompt, secure)
    return fallback, "local_stub"


@app.route("/")
def index():
    return render_template("index.html")


@app.post("/api/generate")
def generate():
    payload = request.get_json(force=True)
    prompt = payload.get("prompt", "")
    secure = bool(payload.get("secure", False))

    try:
        content, source = generate_application(prompt, secure)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    return jsonify({"result": content, "secure": secure, "source": source})


if __name__ == "__main__":
    app.run(debug=True)
