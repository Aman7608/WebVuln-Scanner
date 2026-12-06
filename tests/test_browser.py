"""Tests for the optional real-browser crawler and the DOM-based XSS check.

They are skipped when Playwright or a browser (Edge / Chrome / Chromium) is not installed.
"""

import pytest

from database import db
from scanner import target_manager
from scanner.analysis.findings_collector import FindingsCollector
from scanner.engine import browser as browser_tools
from scanner.engine.request_handler import RequestHandler

pytest.importorskip("playwright.sync_api")


@pytest.fixture(scope="session")
def browser_works():
    """Skip the browser tests if no browser can be started on this computer."""
    from playwright.sync_api import sync_playwright
    try:
        with sync_playwright() as playwright:
            browser_tools.launch(playwright, "http://127.0.0.1/").close()
    except Exception as error:
        pytest.skip(f"no browser available: {error}")
    return True


# ------------------------------------------------------------------ safety parts (no browser needed)
def test_dns_pin_for_ip_targets():
    assert browser_tools.host_resolver_rules("http://127.0.0.1:5001/") == "MAP * ~NOTFOUND, EXCLUDE 127.0.0.1"


def test_dns_pin_for_named_targets(monkeypatch):
    monkeypatch.setattr(target_manager, "resolve_host", lambda host: ["93.184.215.14"])
    assert browser_tools.host_resolver_rules("https://shop.example.com/") == \
        "MAP shop.example.com 93.184.215.14, MAP * ~NOTFOUND"


def test_dns_pin_refuses_internal_addresses(monkeypatch):
    monkeypatch.setattr("config.settings.PUBLIC_MODE", True)
    monkeypatch.setattr(target_manager, "resolve_host", lambda host: ["10.0.0.5"])
    with pytest.raises(target_manager.TargetError):
        browser_tools.host_resolver_rules("https://evil.example.com/")


def test_request_gate():
    gate = browser_tools.RequestGate("http://127.0.0.1:5001/", max_requests=2, exclude_patterns=["logout"])
    assert gate.allowed("http://127.0.0.1:5001/page")[0]
    assert gate.allowed("data:image/png;base64,AAAA")[0]
    assert gate.allowed("https://example.com/x.js") == (False, "other website")
    assert gate.allowed("http://127.0.0.1:5002/") == (False, "other website")
    assert gate.allowed("http://127.0.0.1:5001/account/logout") == (False, "excluded path")
    gate.count = 2
    assert gate.allowed("http://127.0.0.1:5001/page") == (False, "request limit reached")


def test_browser_option_is_off_in_public_mode(monkeypatch):
    from scanner.engine.scan_engine import build_config
    assert build_config({"use_browser": True})["use_browser"] is True
    monkeypatch.setattr("config.settings.PUBLIC_MODE", True)
    assert build_config({"use_browser": True})["use_browser"] is False


# ------------------------------------------------------------------ with a real browser
def test_browser_cannot_reach_other_sites(lab_url, browser_works):
    from playwright.sync_api import sync_playwright
    gate = browser_tools.RequestGate(lab_url + "/", max_requests=100)
    with sync_playwright() as playwright:
        browser = browser_tools.launch(playwright, lab_url + "/")
        context = browser_tools.new_context(browser, gate)
        page = context.new_page()
        page.goto(lab_url + "/about")
        for address in ("https://example.com/", "http://localhost:9/"):
            outcome = page.evaluate("u => fetch(u).then(() => 'loaded', () => 'blocked')", address)
            assert outcome == "blocked"
        browser.close()
    assert {reason for _, reason in gate.blocked} == {"other website"}


def test_browser_crawl_finds_what_the_normal_crawler_cannot(lab_url, browser_works):
    from scanner.crawler.browser_crawler import BrowserCrawler
    from scanner.crawler.crawler import Crawler

    start = lab_url + "/spa"
    normal = Crawler(RequestHandler(start, delay=0), start, max_depth=1, max_pages=10).crawl()
    assert not any(p.url.endswith("/api/catalog") for p in normal.injection_points)

    handler = RequestHandler(start, delay=0)
    result = BrowserCrawler(handler, start, max_depth=1, max_pages=10).crawl()
    points = {(p.method, p.url.replace(lab_url, ""), tuple(p.params)) for p in result.injection_points}
    assert ("GET", "/api/catalog", ("category",)) in points             # hidden API found
    routes = {r.replace(lab_url, "") for r in result.hash_routes}
    assert "/spa#/search?q=chess" in routes and "/spa#/products?category=books" in routes
    assert handler.request_count > 0                                     # counted in the scan total


def test_dom_xss_found_and_safe_twin_not_reported(lab_url, browser_works):
    from scanner.vulnerabilities.dom_xss_scanner import scan_dom_xss
    start = lab_url + "/spa"
    collector = FindingsCollector()
    routes = [start + "#/search?q=chess", start + "#/search-safe?q=chess"]
    scan_dom_xss(RequestHandler(start, delay=0), start, [lab_url + "/search?q=laptop"], routes, collector)

    found = {(f.url.replace(lab_url, ""), f.parameter) for f in collector.findings}
    assert found == {("/spa#/search", "q")}            # not the safe twin, not the server-side /search
    finding = collector.findings[0]
    assert finding.vuln_type == "dom_xss" and finding.severity == "High"
    assert "server never receives it" in finding.evidence


def test_full_scan_with_browser_option(db_path, lab_url, browser_works):
    from scanner.engine.scan_engine import build_config, create_scan, run_scan
    config = build_config({"delay": 0, "max_pages": 12, "max_depth": 1, "use_browser": True,
                           "modules": ["xss", "sqli"]})
    scan_id, target = create_scan(db_path, lab_url + "/spa", config)
    run_scan(db_path, scan_id, target, config)

    scan = db.get_scan(db_path, scan_id)
    assert scan["status"] == "completed", scan["error_message"]
    found = {(f["vuln_type"], f["url"].replace(lab_url, ""), f["parameter"])
             for f in db.get_findings(db_path, scan_id)}
    assert ("dom_xss", "/spa#/search", "q") in found
    assert ("sql_injection", "/api/catalog", "category") in found
    sources = {u["source"] for u in db.get_discovered_urls(db_path, scan_id)}
    assert {"browser", "browser-api"} <= sources


def test_new_scan_page_shows_browser_option(user_client):
    assert b'name="use_browser"' in user_client.get("/scan").data
