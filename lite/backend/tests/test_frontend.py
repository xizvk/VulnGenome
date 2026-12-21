"""Browser regressions for the console, using explicit API fixtures, not solver claims."""
from __future__ import annotations

import copy
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import pytest

ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture(scope="module")
def console_url(tmp_path_factory):
    import httpx

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = os.environ.copy()
    env["VULNGENOME_LITE_DATA_DIR"] = str(tmp_path_factory.mktemp("console") / "runtime")
    env["PYTHONPATH"] = os.pathsep.join((str(ROOT / "src"), str(ROOT / "lite/backend")))
    server = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    base = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            if server.poll() is not None:
                pytest.fail("Console server exited during startup")
            try:
                if httpx.get(f"{base}/api/v1/health", timeout=1).is_success:
                    break
            except httpx.HTTPError:
                pass
            time.sleep(.1)
        else:
            pytest.fail("Console server did not start")
        yield base
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=5)


@pytest.fixture(scope="module")
def browser():
    playwright = pytest.importorskip("playwright.sync_api")
    executable = os.environ.get("PLAYWRIGHT_CHROMIUM_EXECUTABLE") or shutil.which("chromium") or shutil.which("google-chrome")
    with playwright.sync_playwright() as runtime:
        if not executable and not Path(runtime.chromium.executable_path).is_file():
            pytest.skip("Install Chromium or set PLAYWRIGHT_CHROMIUM_EXECUTABLE to run UI tests")
        instance = runtime.chromium.launch(headless=True, **({"executable_path": executable} if executable else {}))
        yield instance
        instance.close()


@pytest.fixture
def page(browser):
    context = browser.new_context(viewport={"width": 1440, "height": 1000}, accept_downloads=True)
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    yield page
    context.close()
    assert not errors, errors


def job(job_id="a" * 32, *, status="completed", name="transfer_vulnerable.so"):
    record = {
        "id": job_id, "status": status, "stage": status.upper(),
        "created_at": "2026-01-02T10:30:00+00:00", "updated_at": "2026-01-02T10:31:00+00:00",
        "vulnerable_name": name, "patched_name": "transfer_patched.so",
        "vulnerable_sha256": "1" * 64, "patched_sha256": "2" * 64, "result": None,
    }
    if status == "running":
        record["stage"] = "ANALYZING"
    if status == "completed":
        record["result"] = {
            "analysis_status": "COMPLETED",
            "verification": {
                "vulnerable": {"status": "POTENTIAL_VIOLATION", "solver_result": "sat", "capacity": 16},
                "patched": {"status": "PROPERTY_HOLDS_WITHIN_MODEL", "solver_result": "unsat", "capacity": 16},
            },
            "inference": {"selected": {"function": "transfer", "call": "sensitive_sink"}, "attempts": [{}]},
            "artifacts": {"vulnerable": {"analysis": {"functions": [{"name": "sensitive_sink", "address": 4096, "blocks": [], "calls": []}]}}},
            "evidence": [{"evidence_id": "ev-one", "kind": "call", "function": "transfer", "binary_sha256": "1" * 64}, {"evidence_id": "ev-two", "kind": "extent", "function": "sink", "binary_sha256": "2" * 64}],
        }
    return record


def mock_api(page, records):
    state = {"records": {item["id"]: copy.deepcopy(item) for item in records}, "unavailable": False, "intelligence_unavailable": False, "accepted_job": None}

    def handler(route):
        path = urlparse(route.request.url).path
        if state["unavailable"]:
            route.fulfill(status=503, json={"detail": "Service temporarily unavailable"})
        elif path.endswith("/health"):
            route.fulfill(json={"status": "ok", "angr_available": True})
        elif path == "/api/v1/analyses":
            if route.request.method == "POST":
                if state["accepted_job"]:
                    route.fulfill(status=202, json={"id": state["accepted_job"]})
                else:
                    route.fulfill(status=422, json={"detail": "Expected an ELF64 shared object"})
            else:
                route.fulfill(json={"items": list(state["records"].values())})
        elif path.endswith("/intelligence"):
            if state["intelligence_unavailable"]:
                route.fulfill(status=503, json={"detail": "Report service unavailable"})
            else:
                route.fulfill(json={"provider": "deterministic_local_fallback", "explanation": {"summary": "Fixture explanation", "citations": [{"source_ids": ["source-local"], "evidence_ids": ["ev-one"]}]}, "retrieval": [{"source_id": "source-local", "path": "docs/profile.md", "sha256": "3" * 64, "score": 1, "excerpt": "Supported test profile"}]})
        elif "/report" in path:
            route.fulfill(body='{"fixture":true}', content_type="application/json", headers={"Content-Disposition": 'attachment; filename="report.json"'})
        else:
            record = state["records"].get(path.split("/")[-1])
            route.fulfill(status=200 if record else 404, json=record or {"detail": "Investigation not found"})

    page.route("**/api/v1/**", handler)
    return state


def test_assets_are_served_and_history_supports_filters_sort_and_keyboard(page, console_url):
    from playwright.sync_api import expect

    first, second = job(), job("b" * 32, status="failed", name="other.so")
    second["created_at"] = "2026-01-01T10:30:00+00:00"
    mock_api(page, [first, second])
    page.goto(console_url)
    expect(page.locator("#stat-total")).to_have_text("2")
    assert page.locator(".shell").evaluate("el => getComputedStyle(el).display") == "grid"
    assert page.request.get(f"{console_url}/assets/console.css").status == 200
    assert page.request.get(f"{console_url}/assets/console.js").status == 200
    assert page.request.get(f"{console_url}/assets/index.html").status == 404
    page.locator("#investigation-search").fill("other")
    expect(page.locator("#recent-list .job-row")).to_have_count(1)
    page.locator("#status-filter").select_option("completed")
    expect(page.get_by_text("No matching investigations")).to_be_visible()
    page.get_by_role("button", name="Clear filters").click()
    page.locator("#sort-date").click()
    expect(page.locator("#recent-list .job-link").first).to_have_text("other.so")
    page.keyboard.press("Control+k")
    expect(page.get_by_role("dialog")).to_be_visible()
    page.locator("#command-search").fill("New analysis")
    page.keyboard.press("Enter")
    expect(page.locator("#view-upload")).to_be_visible()
    page.go_back()
    expect(page.locator("#view-dashboard")).to_be_visible()


def test_upload_validation_removal_and_server_errors_preserve_selection(page, console_url):
    from playwright.sync_api import expect

    mock_api(page, [])
    page.goto(f"{console_url}/#upload")
    submit = page.locator("#analyze-button")
    expect(submit).to_be_disabled()
    page.locator("#vulnerable-file").set_input_files({"name": "empty.so", "mimeType": "application/octet-stream", "buffer": b""})
    expect(page.locator("#toast")).to_contain_text("empty")
    assert page.locator("#vulnerable-file").evaluate("el => el.files.length") == 0
    for role in ("vulnerable", "patched"):
        page.locator(f"#{role}-file").set_input_files({"name": f"{role}.so", "mimeType": "application/octet-stream", "buffer": b"not an ELF"})
    expect(submit).to_be_enabled()
    submit.click()
    expect(page.locator("#upload-result")).to_contain_text("Expected an ELF64")
    expect(submit).to_be_enabled()
    assert page.locator("#patched-file").evaluate("el => el.files[0].name") == "patched.so"
    page.get_by_role("button", name="Remove patched artifact").click()
    expect(submit).to_be_disabled()
    expect(page.locator("#patched-meta")).to_have_text("No artifact selected")



def test_accepted_upload_opens_workbench_and_can_start_another_pair(page, console_url):
    from playwright.sync_api import expect

    record = job()
    state = mock_api(page, [record])
    state["accepted_job"] = record["id"]
    page.goto(f"{console_url}/#upload")
    for role in ("vulnerable", "patched"):
        page.locator(f"#{role}-file").set_input_files({"name": f"{role}.so", "mimeType": "application/octet-stream", "buffer": b"ui-fixture"})
    page.locator("#analyze-button").click()
    expect(page.locator("#job-status")).to_have_text("COMPLETED")
    expect(page.locator("#export-json")).to_be_enabled()
    assert page.url.endswith(f"#analysis/{record['id']}")
    page.get_by_role("button", name="New analysis", exact=True).click()
    expect(page.locator("#analyze-button")).to_be_enabled()
    expect(page.locator("#analyze-button")).to_contain_text("Validate pair & analyze")


def test_switching_jobs_clears_evidence_reports_and_exports(page, console_url):
    from playwright.sync_api import expect

    first, second = job(), job("b" * 32, status="running", name="new_baseline.so")
    mock_api(page, [first, second])
    page.goto(f"{console_url}/#analysis/{first['id']}")
    expect(page.locator("#solver-results")).to_contain_text("POTENTIAL_VIOLATION")
    expect(page.locator("#functions-view")).to_contain_text("sensitive_sink")
    page.locator("#evidence-search").fill("sink")
    expect(page.locator("#evidence-view .evidence-row")).to_have_count(1)
    page.get_by_role("button", name="AI analyst", exact=True).click()
    expect(page.locator("#intel-explanation")).to_contain_text("Fixture explanation")
    page.get_by_role("button", name="Command center", exact=False).click()
    page.get_by_role("link", name="new_baseline.so", exact=True).click()
    expect(page.locator("#job-title")).to_contain_text("bbbbbbbbbbbb")
    expect(page.locator("#solver-results")).not_to_contain_text("POTENTIAL_VIOLATION")
    expect(page.locator("#evidence-view .evidence-row")).to_have_count(0)
    expect(page.locator("#export-json")).to_be_disabled()
    expect(page.locator("#progress-list .done")).to_have_count(2)
    page.get_by_role("button", name="AI analyst", exact=True).click()
    expect(page.locator("#intel-data")).to_be_hidden()
    expect(page.locator("#intel-empty")).to_contain_text("Waiting for investigation")


def test_inconclusive_stages_and_retry_after_failed_history(page, console_url):
    from playwright.sync_api import expect

    record = job(status="inconclusive")
    state = mock_api(page, [record])
    state["unavailable"] = True
    page.goto(console_url)
    expect(page.get_by_text("Could not load investigations")).to_be_visible()
    state["unavailable"] = False
    page.get_by_role("button", name="Try again").click()
    expect(page.locator("#stat-inconclusive")).to_have_text("1")
    page.get_by_role("link", name="transfer_vulnerable.so", exact=True).click()
    expect(page.locator("#job-status")).to_have_text("INCONCLUSIVE")
    expect(page.locator("#progress-list .done")).to_have_count(0)
    page.get_by_role("button", name="AI analyst", exact=True).click()
    expect(page.locator("#intel-empty")).to_contain_text("No report was produced")


def test_report_retry_and_json_download(page, console_url):
    from playwright.sync_api import expect

    record = job()
    state = mock_api(page, [record])
    state["intelligence_unavailable"] = True
    page.goto(f"{console_url}/#intelligence/{record['id']}")
    expect(page.locator("#intel-empty")).to_contain_text("Report unavailable")
    state["intelligence_unavailable"] = False
    page.get_by_role("button", name="Try again").click()
    expect(page.locator("#intel-provider")).to_have_text("LOCAL ANALYST")
    expect(page.locator("#intel-sources")).to_contain_text("source-local")
    page.get_by_role("button", name="Analysis workbench", exact=True).click()
    with page.expect_download() as download:
        page.get_by_role("button", name="Export JSON").click()
    assert download.value.suggested_filename == "report.json"


def test_mobile_layout_and_untrusted_filenames(page, console_url):
    from playwright.sync_api import expect

    record = job(name='<img src=x onerror="window.injected=true">')
    mock_api(page, [record])
    page.set_viewport_size({"width": 390, "height": 844})
    page.goto(console_url)
    expect(page.locator("#stat-total")).to_have_text("1")
    expect(page.locator("#recent-list img")).to_have_count(0)
    assert page.evaluate("window.injected") is None
    for view in ("upload", "analysis", "intelligence", "dashboard"):
        page.locator(f'.nav [data-view="{view}"]').click()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), view
    page.keyboard.press("Control+k")
    expect(page.get_by_role("dialog")).to_be_visible()
    page.keyboard.press("Escape")
    expect(page.get_by_role("dialog")).to_be_hidden()
