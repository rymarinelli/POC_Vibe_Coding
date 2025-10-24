import sys
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app import app


@pytest.fixture
def client():
    with app.test_client() as client:
        yield client


def test_index_contains_generator_form(client):
    response = client.get("/")
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "id=\"generator-form\"" in html
    assert "id=\"prompt-input\"" in html
    assert "id=\"security-filter\"" in html
    assert "id=\"validation-select\"" in html


def test_generate_returns_payload_for_ui(client):
    response = client.post(
        "/api/generate",
        json={
            "prompt": "Create a secure analytics dashboard",
            "secure": True,
            "validation_mode": "comprehensive",
        },
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert isinstance(payload, dict)

    expected_keys = {
        "result",
        "secure",
        "source",
        "preview",
        "preview_id",
        "sandbox_url",
        "validation",
        "sandbox",
        "prompt_tokens",
        "history",
        "dependencies",
        "commits",
        "rule_set",
        "architecture",
    }

    assert expected_keys.issubset(payload.keys())
    assert isinstance(payload["result"], str)
    assert payload["result"].strip()
    assert isinstance(payload["secure"], bool)
    assert isinstance(payload["validation"], dict)
    assert payload["validation"].get("mode") in {"guided", "comprehensive"}
    assert isinstance(payload["prompt_tokens"], list)
    assert isinstance(payload["history"], list)
    assert isinstance(payload["dependencies"], dict)
    assert isinstance(payload["commits"], list)
    assert isinstance(payload["rule_set"], list)
    assert isinstance(payload["architecture"], dict)
