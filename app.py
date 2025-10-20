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
LOCAL_MODEL_ID = os.environ.get("APP_LOCAL_MODEL_ID")
LOCAL_MODEL_MAX_INPUT_TOKENS = int(os.environ.get("APP_LOCAL_MODEL_MAX_INPUT_TOKENS", "768"))
LOCAL_MODEL_MAX_NEW_TOKENS = int(os.environ.get("APP_LOCAL_MODEL_MAX_NEW_TOKENS", "512"))
LOCAL_MODEL_LOCAL_ONLY = os.environ.get("APP_LOCAL_MODEL_LOCAL_ONLY", "0") == "1"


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

    local_result = _generate_with_local_model(user_prompt, secure)
    if local_result:
        return local_result, "local_model"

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
