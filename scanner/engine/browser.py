"""
Real browser support (optional) - for JavaScript-heavy websites.

The normal crawler downloads HTML and reads it. Modern "single-page apps"
(Angular, React, Vue - for example OWASP Juice Shop) build their pages with
JavaScript, so most of their links, forms and API calls only exist after the
JavaScript has run. For those sites the scanner can drive a real browser
(Microsoft Edge or Google Chrome, already installed on most PCs) through
Playwright, without a window ("headless").

A browser opens its OWN network connections, so it would get around the
scanner's safety rules. This file keeps them in place:

  1. DNS pinning: the browser is told that the target's name points to the
     exact IP address the scanner already checked, and that every other name
     does not exist. So a domain cannot switch to 127.0.0.1 halfway through
     (DNS rebinding), and the page cannot load other websites.
  2. Every request the browser wants to make goes through check_request()
     first: other websites, excluded paths (logout, reset ...) and anything
     over the request limit are blocked.
  3. WebSockets are blocked completely, and service workers are off.

Playwright is an optional install:  pip install -r requirements-browser.txt
"""

import ipaddress
import logging
from urllib.parse import urlparse

from config import settings
from scanner import target_manager

logger = logging.getLogger(__name__)

# Tried in this order. Edge comes with Windows, Chrome is common everywhere,
# "chromium" is Playwright's own browser (needs: python -m playwright install chromium).
BROWSER_CHANNELS = ("msedge", "chrome", "chromium")


class BrowserNotAvailable(Exception):
    """Raised when Playwright or a browser is missing."""


def playwright_installed():
    try:
        import playwright.sync_api  # noqa: F401
        return True
    except ImportError:
        return False


def browser_option_available():
    """The New Scan page shows the browser option only when this is True."""
    return playwright_installed() and not settings.PUBLIC_MODE


def host_resolver_rules(target_url):
    """Chromium rule text: the target name -> the checked IP, every other name -> not found."""
    host = urlparse(target_url).hostname
    try:
        ipaddress.ip_address(host.strip("[]"))
        # The target is an IP address: every NAME fails, the IP itself is left alone
        return f"MAP * ~NOTFOUND, EXCLUDE {host}"
    except ValueError:
        pass
    ips = [ip for ip in target_manager.resolve_host(host)
           if target_manager.is_connection_allowed(host, ip)]
    if not ips:
        raise target_manager.TargetError(f"'{host}' has no address the scanner is allowed to use.")
    ip = ips[0]
    if ":" in ip:
        ip = f"[{ip}]"
    return f"MAP {host} {ip}, MAP * ~NOTFOUND"


def launch(playwright, target_url):
    """Start a headless browser that can only reach the target's checked address."""
    args = [f"--host-resolver-rules={host_resolver_rules(target_url)}",
            "--disable-background-networking", "--no-first-run"]
    problems = []
    for channel in BROWSER_CHANNELS:
        try:
            options = {"headless": True, "args": args}
            if channel != "chromium":
                options["channel"] = channel
            browser = playwright.chromium.launch(**options)
            logger.info("Using %s %s for the browser crawl", channel, browser.version)
            return browser
        except Exception as error:          # this browser is not installed, try the next one
            problems.append(f"{channel}: {str(error).splitlines()[0][:80]}")
    raise BrowserNotAvailable(
        "No browser could be started (" + "; ".join(problems) + "). Install Edge or Chrome, or run: "
        "python -m playwright install chromium")


class RequestGate:
    """Decides, for every request the browser wants to make, whether it may go out."""

    def __init__(self, target_url, max_requests, exclude_patterns=None, cancel_check=None):
        self.target_url = target_url
        self.max_requests = max_requests
        self.exclude_patterns = [p.lower() for p in (exclude_patterns or [])]
        self.cancel_check = cancel_check
        self.count = 0
        self.blocked = []                    # (url, reason) for the evidence / logs

    def allowed(self, url):
        parsed = urlparse(url)
        if parsed.scheme in ("data", "blob", "about"):
            return True, ""                   # no network involved
        if not target_manager.is_in_scope(url, self.target_url):
            return False, "other website"
        text = (parsed.path + "?" + parsed.query).lower()
        if any(pattern in text for pattern in self.exclude_patterns):
            return False, "excluded path"
        if self.count >= self.max_requests:
            return False, "request limit reached"
        if self.cancel_check and self.cancel_check():
            return False, "scan cancelled"
        return True, ""

    def install(self, context):
        """Hook the gate into a Playwright browser context."""
        def on_route(route):
            ok, reason = self.allowed(route.request.url)
            if ok:
                if not route.request.url.startswith(("data:", "blob:")):
                    self.count += 1
                route.continue_()
            else:
                if len(self.blocked) < 200:
                    self.blocked.append((route.request.url, reason))
                route.abort("blockedbyclient")

        context.route("**/*", on_route)
        if hasattr(context, "route_web_socket"):
            context.route_web_socket("**", lambda websocket: websocket.close())


def new_context(browser, gate, cookies=None):
    """A fresh browser profile with the safety gate and (optionally) the login cookies."""
    context = browser.new_context(user_agent=settings.USER_AGENT + " browser",
                                  service_workers="block", java_script_enabled=True)
    gate.install(context)
    if cookies:
        context.add_cookies(cookies)
    return context


def cookies_for_browser(session, target_url):
    """Copy the scanner's login cookies (from requests) into the browser."""
    host = urlparse(target_url).hostname
    result = []
    for cookie in session.cookies:
        result.append({"name": cookie.name, "value": cookie.value,
                       "domain": cookie.domain or host, "path": cookie.path or "/"})
    return result
