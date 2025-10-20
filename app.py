from __future__ import annotations

import os
from functools import lru_cache

from flask import Flask, jsonify, render_template, request
from huggingface_hub import InferenceClient
from huggingface_hub.utils import HfHubHTTPError

app = Flask(__name__)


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


def generate_application(user_prompt: str, secure: bool) -> str:
    """Invoke the Hugging Face text generation model with deterministic settings."""

    if not user_prompt.strip():
        raise ValueError("A prompt describing the desired application is required.")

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
        raise RuntimeError("The Hugging Face inference request failed.") from error
    except Exception as error:  # pragma: no cover - defensive
        raise RuntimeError("Unable to generate the application from the provided prompt.") from error

    return result.strip()


@app.route("/")
def index():
    return render_template("index.html")


@app.post("/api/generate")
def generate():
    payload = request.get_json(force=True)
    prompt = payload.get("prompt", "")
    secure = bool(payload.get("secure", False))

    try:
        content = generate_application(prompt, secure)
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    except RuntimeError as error:
        return jsonify({"error": str(error)}), 502

    return jsonify({"result": content, "secure": secure})


if __name__ == "__main__":
    app.run(debug=True)
