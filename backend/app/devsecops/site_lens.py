"""Read-only inventory of a site's published navigation."""

import ipaddress
import re
import socket
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from email.message import Message
from fnmatch import translate
from html.parser import HTMLParser
from threading import Lock
from time import monotonic, sleep
from urllib.parse import SplitResult, quote, unquote, urljoin, urlsplit
from uuid import uuid4

from pydantic import BaseModel
from requests.certs import where as ca_bundle
from urllib3 import HTTPConnectionPool, HTTPSConnectionPool, Timeout
from urllib3.exceptions import HTTPError


USER_AGENT = "SiteLens"
BATCH_PAGES = 24
BATCH_SECONDS = 20
MIN_REQUEST_INTERVAL = 0.5
CRAWL_IDLE_SECONDS = 30 * 60
MAX_BODY_BYTES = 256 * 1024
MAX_ROBOTS_BYTES = 512 * 1024
MAX_URL_LENGTH = 2048
REQUEST_SECONDS = 4
REDIRECTS = {301, 302, 303, 307, 308}
RobotRule = tuple[int, bool, re.Pattern[str]]


class SiteLensTargetError(ValueError):
    pass


class SiteLensCrawlMissingError(LookupError):
    pass


class SiteLensCrawlConflictError(ValueError):
    pass


class SitePage(BaseModel):
    path: str
    status: int | None = None
    title: str | None = None
    description: str | None = None
    heading: str | None = None
    content_type: str | None = None
    language: str | None = None
    canonical: str | None = None
    depth: int
    found_on: str | None = None
    links: int = 0
    redirect: str | None = None
    note: str | None = None


class SiteInventory(BaseModel):
    target: str
    crawl_id: str
    pages: list[SitePage]
    next_batch: int | None = None
    pending_pages: int = 0
    skipped_by_robots: int = 0
    limit_reached: bool = False
    notice: str | None = None


@dataclass(frozen=True)
class _PageResponse:
    status: int
    location: str | None
    content_type: str | None
    body: str | None = None
    note: str | None = None


def _normalize_url(url: str) -> SplitResult:
    if len(url) > MAX_URL_LENGTH or re.search(r"[\s\x00-\x1f\x7f\\]", url):
        raise ValueError("Invalid URL")
    parts = urlsplit(url)
    port = {"http": 80, "https": 443}.get(parts.scheme)
    if not port or not parts.hostname or parts.username is not None or parts.password is not None:
        raise ValueError("Invalid origin")
    if parts.port not in (None, port) or "?" in url.split("#", 1)[0] or "%" in parts.hostname:
        raise ValueError("Unsupported port, query, or host")

    host = parts.hostname.rstrip(".").encode("idna").decode("ascii")
    if not host:
        raise ValueError("Empty host")
    authority = f"[{host}]" if ":" in host else host
    path = quote(parts.path or "/", safe="/%!$&'()*+,;=:@")
    decoded = unquote(path)
    if decoded.startswith("//") or "\\" in decoded or {".", ".."}.intersection(decoded.split("/")):
        raise ValueError("Invalid page path")
    return SplitResult(parts.scheme, authority, path, "", "")


def _same_origin_path(base: str, reference: str, origin: str) -> str | None:
    reference = reference.strip()
    if not reference or reference.startswith("#"):
        return None
    try:
        parts = _normalize_url(urljoin(base, reference))
    except ValueError:
        return None
    if f"{parts.scheme}://{parts.netloc}" == origin:
        return parts.path
    return None


def _open_pool(target: SplitResult) -> HTTPConnectionPool:
    host = target.hostname
    port = 443 if target.scheme == "https" else 80
    try:
        records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        addresses = [ipaddress.ip_address(record[4][0]) for record in records]
    except (OSError, ValueError):
        raise SiteLensTargetError("The website address could not be resolved.") from None
    if not addresses or any(not _is_public(address) for address in addresses):
        raise SiteLensTargetError("SiteLens accepts only websites on public network addresses.")

    # Pin the resolved address while keeping the original HTTP host and TLS identity.
    address = str(min(addresses, key=lambda item: item.version))
    if target.scheme == "https":
        return HTTPSConnectionPool(
            address, port=port, server_hostname=host, assert_hostname=host,
            cert_reqs="CERT_REQUIRED", ca_certs=ca_bundle(),
        )
    return HTTPConnectionPool(address, port=port)


def _is_public(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return False
        if address.is_site_local or address.sixtofour is not None or address.teredo is not None:
            return False
    return address.is_global and not (address.is_multicast or address.is_reserved)


class _NavigationParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.language = None
        self.canonical = None
        self.base = None
        self.links: list[str] = []
        self.title: list[str] = []
        self.heading: list[str] = []
        self.description = None
        self._in_title = False
        self._in_heading = False
        self._first_heading_seen = False
        self.nofollow = False

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        href = attributes.get("href")
        relations = (attributes.get("rel") or "").lower().split()
        if tag == "html" and self.language is None:
            self.language = (attributes.get("lang") or "").strip()[:40] or None
        elif tag == "title" and not self.title:
            self._in_title = True
        elif tag == "h1" and not self._first_heading_seen:
            self._in_heading = True
            self._first_heading_seen = True
        elif tag == "base" and href and self.base is None:
            self.base = href
        elif tag == "link" and href and "canonical" in relations and self.canonical is None:
            self.canonical = href
        elif tag in ("a", "area") and href and "nofollow" not in relations:
            self.links.append(href)
        elif tag == "meta":
            name = (attributes.get("name") or "").lower()
            content = attributes.get("content") or ""
            if name == "description" and self.description is None:
                self.description = " ".join(content.split())[:400] or None
            elif name in ("robots", USER_AGENT.lower()):
                directives = re.split(r"[\s,]+", content.lower())
                self.nofollow |= "nofollow" in directives or "none" in directives

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False
        elif tag == "h1":
            self._in_heading = False

    def handle_data(self, data):
        if self._in_title:
            self.title.append(data)
        if self._in_heading:
            self.heading.append(data)


def _fetch(
    pool: HTTPConnectionPool, authority: str, path: str, deadline: float, *, robots: bool = False,
) -> _PageResponse:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError
    with pool.urlopen(
        "GET", path, redirect=False, retries=False, preload_content=False,
        headers={"Host": authority, "User-Agent": USER_AGENT, "Accept-Encoding": "identity"},
        timeout=Timeout(total=min(REQUEST_SECONDS, remaining)),
    ) as response:
        status = response.status
        location = response.headers.get("Location")
        content = Message()
        content_type = None
        if header := response.headers.get("Content-Type"):
            content["Content-Type"] = header
            content_type = content.get_content_type()
        if not 200 <= status < 300 or (not robots and content_type not in ("text/html", "application/xhtml+xml")):
            return _PageResponse(status, location, content_type)
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            return _PageResponse(status, location, content_type, note="Response uses an unsupported encoding.")
        body = bytearray()
        max_bytes = MAX_ROBOTS_BYTES if robots else MAX_BODY_BYTES
        while len(body) <= max_bytes:
            if monotonic() >= deadline:
                raise TimeoutError
            block = response.read1(min(16 * 1024, max_bytes + 1 - len(body)), decode_content=False)
            if not block:
                break
            body.extend(block)
        truncated = len(body) > max_bytes
        try:
            decoded = body[:max_bytes].decode(content.get_content_charset("utf-8"), errors="replace")
        except (LookupError, UnicodeError):
            decoded = body[:max_bytes].decode("utf-8", errors="replace")
        return _PageResponse(
            status, location, content_type, decoded, "Response exceeded the size limit." if truncated else None,
        )


def _robots_path(path: str) -> str:
    def normalize_escape(match: re.Match[str]) -> str:
        character = chr(int(match[1], 16))
        if character.isascii() and (character.isalnum() or character in "-._~"):
            return character
        return match[0].upper()

    return re.sub(r"%([0-9a-fA-F]{2})", normalize_escape, quote(path, safe="/%!$&'()*+,;=:@?"))


def _parse_robots(body: str) -> list[RobotRule]:
    product = USER_AGENT.lower()
    groups: dict[str, list[tuple[str, bool]]] = {product: [], "*": []}
    agents: set[str] = set()
    has_directives = False
    has_product_group = False
    for line in body.lstrip("\ufeff").splitlines():
        key, _, value = line.split("#", 1)[0].partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "user-agent" and value:
            if has_directives:
                agents.clear()
                has_directives = False
            agent = value.lower()
            if agent in groups:
                agents.add(agent)
                has_product_group |= agent == product
        elif key in ("allow", "disallow"):
            has_directives = True
            if value.startswith("/") or value == "*":
                for agent in agents:
                    groups[agent].append((value, key == "allow"))

    rules: list[RobotRule] = []
    for pattern, allowed in set(groups[product if has_product_group else "*"]):
        normalized = _robots_path(pattern)
        glob = normalized.removesuffix("$").replace("?", "[?]")
        if not normalized.endswith("$"):
            glob += "*"
        rules.append((len(normalized), allowed, re.compile(translate(glob))))
    return sorted(rules, key=lambda rule: (rule[0], rule[1]), reverse=True)


def _robots_allows(rules: list[RobotRule], path: str) -> bool:
    if not rules or path == "/robots.txt":
        return True
    normalized = _robots_path(path)
    return next((allowed for _, allowed, rule in rules if rule.match(normalized)), True)


def _robots_rules(pool: HTTPConnectionPool, authority: str, origin: str, deadline: float) -> list[RobotRule] | None:
    path = "/robots.txt"
    for _ in range(4):
        response = _fetch(pool, authority, path, deadline, robots=True)
        if response.status in REDIRECTS and response.location:
            path = _same_origin_path(origin + path, response.location, origin)
            if path:
                continue
        if response.status in (404, 410):
            return []
        if response.body is not None and not response.note:
            return _parse_robots(response.body)
        break
    return None


def _parse_target(url: str) -> SplitResult:
    candidate = url.strip()
    try:
        return _normalize_url(candidate if "://" in candidate else f"https://{candidate}")
    except ValueError:
        raise SiteLensTargetError("Enter a valid HTTP or HTTPS website address without credentials, a query, or a custom port.") from None


def _inspect_page(pool: HTTPConnectionPool, origin: str, authority: str, page: SitePage, deadline: float) -> list[str]:
    try:
        response = _fetch(pool, authority, page.path, deadline)
    except (HTTPError, OSError):
        page.note = "The page could not be read."
        return []

    page.status = response.status
    page.note = response.note
    page.content_type = response.content_type
    base = origin + page.path
    if response.status in REDIRECTS:
        page.redirect = _same_origin_path(base, response.location or "", origin)
        if page.redirect is None:
            page.note = "Redirect destination is outside the crawl scope or missing."
    if response.body is None:
        return []

    html = _NavigationParser()
    try:
        html.feed(response.body)
        html.close()
    except AssertionError:
        page.note = "The HTML was malformed and could not be fully read."
    page.title = " ".join("".join(html.title).split())[:180] or None
    page.heading = " ".join("".join(html.heading).split())[:180] or None
    page.description = html.description
    page.language = html.language
    if html.base:
        try:
            base = urljoin(base, html.base)
        except ValueError:
            pass
    page.canonical = _same_origin_path(base, html.canonical or "", origin)
    links = dict.fromkeys(
        linked_path for href in html.links
        if (linked_path := _same_origin_path(base, href, origin)) is not None
    )
    page.links = len(links)
    return [] if html.nofollow else list(links)


@dataclass(frozen=True)
class _PendingPage:
    path: str
    depth: int
    found_on: str | None = None


class SiteCrawl:
    def __init__(self, url: str):
        self.target = _parse_target(url)
        self.origin = f"{self.target.scheme}://{self.target.netloc}"
        self.id = uuid4().hex
        self.last_used = monotonic()
        self._pending = deque([_PendingPage(self.target.path, 0)])
        self._known = {self.target.path}
        self._skipped = 0
        self._expected_batch: int | None = 0
        self._last_batch: int | None = None
        self._last_result: SiteInventory | None = None
        self._partial: SiteInventory | None = None

    def next_batch(self, batch: int) -> SiteInventory:
        # Replaying the latest response lets clients recover after a lost response.
        if self._last_result is not None and batch == self._last_batch:
            return self._last_result
        if batch != self._expected_batch:
            raise SiteLensCrawlConflictError("This crawl batch is out of date.")

        if self._partial is None:
            self._partial = SiteInventory(target=self.target.geturl(), crawl_id=self.id, pages=[])
        result = self._partial
        self._scan_batch(result)
        result.skipped_by_robots = self._skipped
        result.pending_pages = len(self._pending)
        result.limit_reached = bool(self._pending)
        result.next_batch = batch + 1 if self._pending else None
        self._expected_batch = result.next_batch
        self._last_batch = batch
        self._last_result = result
        self._partial = None
        if not self._pending:
            self._known.clear()
        return result

    def _scan_batch(self, result: SiteInventory) -> None:
        deadline = monotonic() + BATCH_SECONDS
        authority = self.target.netloc
        with _open_pool(self.target) as pool:
            try:
                rules = _robots_rules(pool, authority, self.origin, deadline)
            except (HTTPError, OSError):
                rules = None
            if rules is None:
                result.notice = "SiteLens could not read the site's robots.txt policy."
                self._pending.clear()
                return

            next_request_at = monotonic() + MIN_REQUEST_INTERVAL
            while self._pending and len(result.pages) < BATCH_PAGES and monotonic() < deadline:
                item = self._pending[0]
                if not _robots_allows(rules, item.path):
                    self._skipped += 1
                    self._pending.popleft()
                    continue

                wait = next_request_at - monotonic()
                if next_request_at >= deadline:
                    break
                if wait > 0:
                    sleep(wait)
                if monotonic() >= deadline:
                    break

                page = SitePage(path=item.path, depth=item.depth, found_on=item.found_on)
                links = _inspect_page(pool, self.origin, authority, page, deadline)
                next_request_at = monotonic() + MIN_REQUEST_INTERVAL
                self._pending.popleft()
                result.pages.append(page)
                if page.status == 429:
                    result.notice = "The site rate limited requests, so SiteLens stopped the crawl."
                    self._pending.clear()
                    break

                if page.redirect and page.redirect not in self._known:
                    self._known.add(page.redirect)
                    self._pending.appendleft(_PendingPage(page.redirect, page.depth, page.path))
                for linked_path in links:
                    if linked_path not in self._known:
                        self._known.add(linked_path)
                        self._pending.append(_PendingPage(linked_path, page.depth + 1, page.path))

        if self._last_result is None and not result.pages and not self._pending and self._skipped:
            result.notice = "The starting page is disallowed by robots.txt."


_crawl_lock = Lock()
_crawls_by_owner: dict[int, SiteCrawl] = {}
_busy_owners: set[int] = set()


def _run_site_batch(
    owner_id: int, batch: int, *, new: SiteCrawl | None = None, crawl_id: str | None = None,
    on_batch: Callable[[SiteInventory], None] | None = None,
) -> SiteInventory:
    with _crawl_lock:
        stale_before = monotonic() - CRAWL_IDLE_SECONDS
        for owner, crawl in list(_crawls_by_owner.items()):
            if owner not in _busy_owners and crawl.last_used < stale_before:
                del _crawls_by_owner[owner]

        crawl = new if new is not None else _crawls_by_owner.get(owner_id)
        if crawl is None or (new is None and crawl.id != crawl_id):
            raise SiteLensCrawlMissingError("This crawl expired or was replaced. Start a new crawl.")
        if owner_id in _busy_owners:
            raise SiteLensCrawlConflictError("A crawl batch is already running.")
        _busy_owners.add(owner_id)

    try:
        result = crawl.next_batch(batch)
        if on_batch is not None:
            on_batch(result)
        with _crawl_lock:
            _crawls_by_owner[owner_id] = crawl
        return result
    finally:
        with _crawl_lock:
            crawl.last_used = monotonic()
            _busy_owners.remove(owner_id)


def crawl_site(
    url: str, *, owner_id: int | None = None, on_batch: Callable[[SiteInventory], None] | None = None,
) -> SiteInventory:
    crawl = SiteCrawl(url)
    if owner_id is None:
        return crawl.next_batch(0)
    return _run_site_batch(owner_id, 0, new=crawl, on_batch=on_batch)


def continue_site_crawl(
    owner_id: int, crawl_id: str, batch: int, *, on_batch: Callable[[SiteInventory], None] | None = None,
) -> SiteInventory:
    return _run_site_batch(owner_id, batch, crawl_id=crawl_id, on_batch=on_batch)
