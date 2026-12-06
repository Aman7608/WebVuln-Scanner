"""
Browser Crawler - explores JavaScript-heavy websites with a real (headless) browser.

It does what the normal crawler does, but on the page AFTER its JavaScript
has run, and it also watches what the page does by itself:

  * links and forms in the finished page (many are created by JavaScript)
  * API calls the page makes while loading (fetch / XMLHttpRequest), e.g.
    /rest/products/search?q=... - these become injection points for the
    normal SQL injection, XSS and other checks
  * "hash routes" such as http://site/#/search that single-page apps use
    instead of real pages
  * route names written inside the JavaScript bundle (Angular/React/Vue route
    lists such as path: "search"), so pages nobody links to are found too

It never clicks buttons or submits forms: it only opens pages, like a visitor
reading the site. All network safety rules live in scanner/engine/browser.py.
"""

import logging
import re
from collections import deque
from urllib.parse import parse_qsl, urlparse, urlunparse

from bs4 import BeautifulSoup

from scanner.crawler.crawler import CrawlResult, InjectionPoint
from scanner.crawler.form_parser import parse_forms
from scanner.crawler.url_parser import get_query_params, normalize_url, url_without_query
from scanner.engine import browser as browser_tools
from scanner.engine.request_handler import ScanCancelled
from scanner.target_manager import is_in_scope

logger = logging.getLogger(__name__)

PAGE_TIMEOUT_MS = 15000
SETTLE_TIMEOUT_MS = 4000     # how long to wait for the page's own API calls to finish
MAX_ROUTES_FROM_JS = 40
MAX_SCRIPT_BYTES = 6_000_000

# Route lists inside JavaScript bundles, e.g. Angular:  {path:"search",component:...}
ROUTE_PATTERN = re.compile(r"""\bpath\s*:\s*["'`]([A-Za-z0-9][A-Za-z0-9_\-/]{0,60})["'`]""")


def page_key(url):
    """Like normalize_url, but keeps SPA routes (#/search) because they are different pages."""
    parsed = urlparse(url)
    fragment = parsed.fragment if parsed.fragment.startswith(("/", "!")) else ""
    key = normalize_url(urlunparse(parsed._replace(fragment="")))
    return key + ("#" + fragment if fragment else "")


def hash_route_parts(url):
    """http://site/#/search?q=x -> ("http://site/#/search", {"q": "x"}). None if not a hash route."""
    parsed = urlparse(url)
    if not parsed.fragment.startswith(("/", "!")):
        return None
    route, _, query = parsed.fragment.partition("?")
    base = urlunparse(parsed._replace(fragment="")) + "#" + route
    return base, dict(parse_qsl(query, keep_blank_values=True))


class BrowserCrawler:
    def __init__(self, handler, start_url, max_depth=2, max_pages=30, extra_start_urls=None,
                 progress_callback=None):
        self.handler = handler                    # gives us cookies, limits, exclusions and cancel
        self.start_url = start_url
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.extra_start_urls = list(extra_start_urls or [])
        self.progress_callback = progress_callback
        self.gate = None

    # ------------------------------------------------------------------ main loop
    def crawl(self):
        from playwright.sync_api import Error as PlaywrightError
        from playwright.sync_api import sync_playwright

        result = CrawlResult()
        result.hash_routes = []          # e.g. http://site/#/search (DOM XSS checks use these)
        result.api_calls = []            # (method, url, content type) the pages made by themselves
        self.gate = browser_tools.RequestGate(
            self.start_url, max(self.handler.max_requests - self.handler.request_count, 0),
            self.handler.exclude_patterns, cancel_check=self.handler.is_cancelled)

        seen = {page_key(self.start_url)}
        queue = deque([(self.start_url, 0)])
        for url in self.extra_start_urls:
            if page_key(url) not in seen:
                seen.add(page_key(url))
                queue.append((url, 0))
        seen_points, api_seen, scripts = set(), set(), []
        uses_hash_routes = False
        routes_added = False

        with sync_playwright() as playwright:
            browser = browser_tools.launch(playwright, self.start_url)
            try:
                context = browser_tools.new_context(
                    browser, self.gate,
                    browser_tools.cookies_for_browser(self.handler.session, self.start_url))
                page = context.new_page()
                page.set_default_timeout(PAGE_TIMEOUT_MS)

                def on_request(request):
                    if request.resource_type in ("xhr", "fetch") and self.gate.allowed(request.url)[0]:
                        key = (request.method, url_without_query(request.url),
                               tuple(sorted(get_query_params(request.url))))
                        if key not in api_seen:
                            api_seen.add(key)
                            result.api_calls.append({
                                "method": request.method, "url": request.url,
                                "content_type": request.headers.get("content-type", ""),
                                "body": request.post_data or "", "page": page.url})

                def on_response(response):
                    if response.request.resource_type == "script" and len(scripts) < 30:
                        scripts.append(response)

                page.on("request", on_request)
                page.on("response", on_response)

                while queue and len(result.pages) < self.max_pages:
                    if self.handler.is_cancelled():
                        raise ScanCancelled("The scan was cancelled.")
                    url, depth = queue.popleft()
                    status = self._open(page, url, PlaywrightError)
                    if status is None:
                        continue
                    result.pages.append({"url": url, "status_code": status, "depth": depth})
                    if self.progress_callback:
                        self.progress_callback(len(result.pages), self.max_pages)

                    links = self._links_and_forms(page, url, result, seen_points)
                    if any(hash_route_parts(link) for link in links) or hash_route_parts(url):
                        uses_hash_routes = True

                    # Routes from the JavaScript bundle (only once, after the first page)
                    if not routes_added:
                        routes_added = True
                        links.extend(self._routes_from_scripts(scripts, uses_hash_routes))

                    if depth >= self.max_depth:
                        continue
                    for link in links:
                        if not is_in_scope(link, self.start_url):
                            continue
                        key = page_key(link)
                        if key not in seen:
                            seen.add(key)
                            queue.append((link, depth + 1))
                context.close()
            finally:
                browser.close()

        self._api_calls_to_points(result, seen_points)
        result.hash_routes = sorted({p["url"] for p in result.pages if hash_route_parts(p["url"])})
        # Count the browser's requests in the scan's total, so the limit covers both
        self.handler.request_count += self.gate.count
        logger.info("Browser crawl: %d pages, %d API calls, %d hash routes, %d requests blocked",
                    len(result.pages), len(result.api_calls), len(result.hash_routes),
                    len(self.gate.blocked))
        return result

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _open(page, url, playwright_error):
        """Open one page and let its JavaScript finish. Returns the status code or None."""
        try:
            response = page.goto(url, wait_until="domcontentloaded")
            try:
                page.wait_for_load_state("networkidle", timeout=SETTLE_TIMEOUT_MS)
            except playwright_error:
                pass                     # a page that keeps polling never goes idle: that is fine
            return response.status if response is not None else 200   # hash routes give no response
        except playwright_error as error:
            logger.info("Browser could not open %s: %s", url, str(error).splitlines()[0])
            return None

    def _links_and_forms(self, page, url, result, seen_points):
        try:
            links = page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)")
            html = page.content()
        except Exception:
            return []
        for form in parse_forms(BeautifulSoup(html, "html.parser"), page.url):
            if not is_in_scope(form.action, self.start_url):
                continue
            result.forms.append(form)
            if form.text_fields():
                self._add_point(result, seen_points, InjectionPoint(
                    form.method, url_without_query(form.action), form.default_values(), "form", url,
                    test_params=form.text_fields()))
        params = get_query_params(url.split("#", 1)[0])
        if params:
            self._add_point(result, seen_points, InjectionPoint(
                "GET", url_without_query(url), params, "url", url))
        return [link for link in links if link.startswith(("http://", "https://"))]

    def _routes_from_scripts(self, scripts, uses_hash_routes):
        """Find route names like path:"search" in the app's JavaScript files."""
        origin = "{0.scheme}://{0.netloc}".format(urlparse(self.start_url))
        routes = []
        for response in scripts:
            try:
                if not is_in_scope(response.url, self.start_url):
                    continue
                body = response.text()
            except Exception:
                continue
            if len(body) > MAX_SCRIPT_BYTES:
                continue
            for match in ROUTE_PATTERN.finditer(body):
                path = match.group(1).strip("/")
                if path and "**" not in path:
                    routes.append(f"{origin}/#/{path}" if uses_hash_routes else f"{origin}/{path}")
        routes = list(dict.fromkeys(routes))[:MAX_ROUTES_FROM_JS]
        if routes:
            logger.info("Found %d routes in the JavaScript bundle", len(routes))
        return routes

    def _api_calls_to_points(self, result, seen_points):
        """Turn the API calls the pages made into injection points for the other checks."""
        for call in result.api_calls:
            url, method = call["url"], call["method"].upper()
            params = get_query_params(url)
            if method == "GET" and params:
                self._add_point(result, seen_points, InjectionPoint(
                    "GET", url_without_query(url), params, "api", call["page"]))
            elif method == "POST" and "application/x-www-form-urlencoded" in call["content_type"]:
                body = dict(parse_qsl(call["body"], keep_blank_values=True))
                if body:
                    self._add_point(result, seen_points, InjectionPoint(
                        "POST", url_without_query(url), body, "api", call["page"]))
            # JSON bodies are not tested yet (the checks send form data) - see README limitations

    @staticmethod
    def _add_point(result, seen_points, point):
        key = (point.method, point.url, tuple(sorted(point.params)))
        if key not in seen_points:
            seen_points.add(key)
            result.injection_points.append(point)
