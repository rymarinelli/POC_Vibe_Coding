from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import app


@pytest.fixture(autouse=True)
def clear_caches():
    """Ensure caches start empty for each test."""

    with app._cache_lock:  # type: ignore[attr-defined]
        app._preview_cache.clear()
        app._pdf_cache.clear()
    yield
    with app._cache_lock:  # type: ignore[attr-defined]
        app._preview_cache.clear()
        app._pdf_cache.clear()


def test_preview_cache_thread_safety():
    num_items = app.PREVIEW_CACHE_LIMIT * 3

    def worker(index: int) -> tuple[int, str, str]:
        html = f"<html><body>preview-{index}</body></html>"
        preview_id = app._store_preview_html(html)
        resolved = app._resolve_preview_html(preview_id)
        assert resolved == html
        return index, preview_id, html

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(worker, range(num_items)))

    survivors = [
        (preview_id, html)
        for index, preview_id, html in results
        if index >= num_items - app.PREVIEW_CACHE_LIMIT
    ]

    assert survivors

    for preview_id, html in survivors:
        assert app._resolve_preview_html(preview_id) == html

    preview_id, html = survivors[-1]

    def read_preview(_: int) -> str | None:
        return app._resolve_preview_html(preview_id)

    with ThreadPoolExecutor(max_workers=8) as executor:
        reads = list(executor.map(read_preview, range(32)))

    assert all(read == html for read in reads)


def test_pdf_cache_thread_safety():
    num_items = app.PDF_CACHE_LIMIT * 3

    def worker(index: int) -> tuple[int, str, bytes]:
        pdf_bytes = f"pdf-{index}".encode()
        pdf_id = app._store_pdf_report(pdf_bytes)
        resolved = app._resolve_pdf_report(pdf_id)
        assert resolved == pdf_bytes
        return index, pdf_id, pdf_bytes

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(worker, range(num_items)))

    survivors = [
        (pdf_id, pdf_bytes)
        for index, pdf_id, pdf_bytes in results
        if index >= num_items - app.PDF_CACHE_LIMIT
    ]

    assert survivors

    for pdf_id, pdf_bytes in survivors:
        assert app._resolve_pdf_report(pdf_id) == pdf_bytes

    pdf_id, pdf_bytes = survivors[-1]

    def read_pdf(_: int) -> bytes | None:
        return app._resolve_pdf_report(pdf_id)

    with ThreadPoolExecutor(max_workers=8) as executor:
        reads = list(executor.map(read_pdf, range(32)))

    assert all(read == pdf_bytes for read in reads)
