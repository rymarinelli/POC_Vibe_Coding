from __future__ import annotations

import pytest

import app


@pytest.mark.parametrize("secure", [True, False])
def test_generate_application_recovers_preview_from_local_model(monkeypatch, secure):
    html_preview = """<!DOCTYPE html>\n<html lang=\"en\"><body><h1>Demo</h1></body></html>"""
    responses = iter([("High level summary", "local_model"), (html_preview, "local_model")])
    prompt_history: list[str | None] = []

    def fake_generate(user_prompt: str, is_secure: bool, *, prompt_override=None):
        assert is_secure is secure
        prompt_history.append(prompt_override)
        return next(responses)

    monkeypatch.setattr(app, "_generate_with_local_model", fake_generate)

    result, source, preview = app.generate_application("Build an interface", secure)

    assert source == "local_model"
    assert preview == html_preview
    assert html_preview in result
    assert prompt_history[0] is None
    assert prompt_history[1] is not None
    assert prompt_history[1].startswith("You are a frontend generator")
    assert len(prompt_history) == 2


def test_programmatic_generator_used_when_model_missing(monkeypatch):
    monkeypatch.setattr(app, "_load_local_model", lambda: None)

    result, source, preview = app.generate_application(
        "Create a compliance and analytics dashboard with alerts",
        True,
    )

    assert source == "local_programmer"
    assert "<!DOCTYPE html>" in result
    assert preview is not None
    assert "compliance" in result.lower()

