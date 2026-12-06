"""
DOM-based XSS Scanner (needs the real browser option).

In DOM-based XSS the SERVER is not the problem. The page's own JavaScript
reads something from the address bar (for example location.hash or ?q=) and
writes it into the page with innerHTML. The input can even sit after the "#",
which is never sent to the server, so the normal XSS check cannot see it.

How we test (still harmless):
  1. Put the made-up marker tag into one URL parameter or hash-route
     parameter, e.g.  http://site/#/search?q=wvsab12cd"'><wvsab12cdx>
  2. Open that address in the real browser and let the JavaScript run.
  3. Ask the live page: "does an element <wvsab12cdx> exist now?"
     If yes, the page's JavaScript turned text from the URL into HTML.
  4. If the server ALREADY sent that tag in its HTML (normal reflected XSS,
     found by xss_scanner.py), we skip it, so it is not reported twice.

Which addresses are tried:
  * pages with ?parameters found by the browser crawl
  * hash routes with parameters, e.g. #/search?q=lamp
  * hash routes without parameters get a "q" parameter, because search
    pages are the most common place for this bug
"""

import logging
from urllib.parse import quote, urlencode, urlparse, urlunparse

from bs4 import BeautifulSoup

from scanner.analysis.findings_collector import Finding
from scanner.crawler.browser_crawler import hash_route_parts
from scanner.crawler.url_parser import get_query_params, url_without_query
from scanner.engine import browser as browser_tools
from scanner.engine.request_handler import ScanCancelled
from scanner.vulnerabilities.xss_scanner import make_marker

logger = logging.getLogger(__name__)

MAX_TESTS = 40
COMMON_HASH_PARAMS = ("q",)

DESCRIPTION = (
    "The page's own JavaScript takes text from the address bar and writes it into the page as HTML "
    "(for example with innerHTML). An attacker can send a link that runs their JavaScript in the "
    "victim's browser. Because the input can sit after the '#', the server never sees it, and "
    "server-side filters and logs do not help."
)
REMEDIATION = (
    "In the JavaScript, write text with textContent (or innerText) instead of innerHTML, or clean "
    "HTML with a sanitizer such as DOMPurify. In Angular avoid bypassSecurityTrustHtml with user "
    "input. A strict Content-Security-Policy adds another layer of protection."
)


def build_tests(pages, hash_routes):
    """Return a list of (label_url, param, function(payload) -> full test URL, is_hash)."""
    tests, seen = [], set()

    for url in pages:
        if hash_route_parts(url) or "#" in url:
            continue
        params = get_query_params(url)
        for name in params:
            key = ("query", url_without_query(url), name)
            if key in seen:
                continue
            seen.add(key)

            def make(payload, url=url, name=name, params=params):
                new = dict(params, **{name: payload})
                return urlunparse(urlparse(url)._replace(query=urlencode(new), fragment=""))
            tests.append((url_without_query(url), name, make, False))

    for url in hash_routes:
        base, params = hash_route_parts(url)
        names = list(params) or list(COMMON_HASH_PARAMS)
        for name in names:
            key = ("hash", base, name)
            if key in seen:
                continue
            seen.add(key)

            def make(payload, base=base, name=name, params=params):
                new = dict(params, **{name: payload})
                return base + "?" + "&".join(f"{quote(k, safe='')}={quote(v, safe='')}"
                                             for k, v in new.items())
            tests.append((base, name, make, True))
    return tests[:MAX_TESTS]


def server_already_reflects(handler, test_url, tag_name):
    """True if the plain HTML from the server already contains the tag (reflected XSS)."""
    response = handler.get(test_url)
    if response is None or "html" not in response.headers.get("Content-Type", "").lower():
        return False
    return BeautifulSoup(response.text, "html.parser").find(tag_name) is not None


def scan_dom_xss(handler, target_url, pages, hash_routes, collector):
    tests = build_tests(pages, hash_routes)
    if not tests:
        return
    from playwright.sync_api import Error as PlaywrightError
    from playwright.sync_api import sync_playwright

    gate = browser_tools.RequestGate(
        target_url, max(handler.max_requests - handler.request_count, 0),
        handler.exclude_patterns, cancel_check=handler.is_cancelled)
    with sync_playwright() as playwright:
        browser = browser_tools.launch(playwright, target_url)
        try:
            context = browser_tools.new_context(
                browser, gate, browser_tools.cookies_for_browser(handler.session, target_url))
            page = context.new_page()
            page.set_default_timeout(15000)
            for label_url, param, make_url, is_hash in tests:
                if handler.is_cancelled():
                    raise ScanCancelled("The scan was cancelled.")
                marker = make_marker()
                tag_name = marker + "x"
                test_url = make_url(f"{marker}\"'><{tag_name}>")
                try:
                    page.goto("about:blank")
                    page.goto(test_url, wait_until="domcontentloaded")
                    try:
                        page.wait_for_load_state("networkidle", timeout=4000)
                    except PlaywrightError:
                        pass
                    page.wait_for_timeout(300)
                    created = page.evaluate("t => document.getElementsByTagName(t).length", tag_name)
                except PlaywrightError as error:
                    logger.info("DOM XSS test could not open %s: %s", test_url, str(error).splitlines()[0])
                    continue
                if not created:
                    continue
                if not is_hash and server_already_reflects(handler, test_url, tag_name):
                    continue        # plain reflected XSS: already reported by xss_scanner.py
                where = ("after the '#' (the server never receives it)" if is_hash
                         else "in the URL, and the server's own HTML does not contain it")
                collector.add(Finding(
                    name="DOM-based Cross-Site Scripting (XSS)", vuln_type="dom_xss",
                    url=label_url, parameter=param, confidence="High",
                    description=DESCRIPTION, remediation=REMEDIATION,
                    evidence=(f"Opened in a real browser: {test_url}\n"
                              f"Result: the page's JavaScript created the made-up element <{tag_name}> "
                              f"from text {where}."),
                ))
            context.close()
        finally:
            browser.close()
    handler.request_count += gate.count
