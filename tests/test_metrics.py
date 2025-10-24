from pathlib import Path
import sys

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app import app, metrics_collector


@pytest.fixture(autouse=True)
def clear_metrics():
    metrics_collector.clear()
    yield
    metrics_collector.clear()


def test_metrics_capture_generation_activity():
    client = app.test_client()

    response_secure = client.post(
        "/api/generate",
        json={"prompt": "Create a secure sample", "secure": True},
    )
    assert response_secure.status_code == 200
    payload_secure = response_secure.get_json()
    sandbox_secure = payload_secure.get("sandbox")
    if sandbox_secure is not None:
        assert isinstance(sandbox_secure.get("languages"), list)

    response_vulnerable = client.post(
        "/api/generate",
        json={"prompt": "Build a demo", "secure": False},
    )
    assert response_vulnerable.status_code == 200

    response_blocked = client.post(
        "/api/generate",
        json={"prompt": "   ", "secure": True},
    )
    assert response_blocked.status_code == 400

    metrics_response = client.get("/api/metrics")
    assert metrics_response.status_code == 200
    payload = metrics_response.get_json()

    totals = payload["totals"]
    assert totals["requests"] == 3
    assert totals["secured"] == 2
    assert totals["blocked"] == 1

    rates = payload["rates"]
    assert rates["secure_percentage"] == pytest.approx(2 / 3, rel=1e-3)
    assert rates["block_rate"] == pytest.approx(1 / 3, rel=1e-3)

    latency = payload["latency"]
    assert latency["p95_ms"] >= latency["p50_ms"]
    assert latency["p50_ms"] >= 0

    uptime = payload["uptime_percentage"]
    assert uptime == pytest.approx((1 - (1 / 3)) * 100, rel=1e-2)

    recent_events = payload["recent_events"]
    assert len(recent_events) == 3
    assert all("timestamp" in event for event in recent_events)

    insights = payload["insights"]
    assert insights and isinstance(insights, list)
