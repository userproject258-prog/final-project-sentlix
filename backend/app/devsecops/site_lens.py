"""Read-only inventory of a site's published navigation."""

import ipaddress
import re
import socket
from collections import deque
from email.message import Message
from fnmatch import translate
from html.parser import HTMLParser
from time import monotonic
from urllib.parse import SplitResult, quote, unquote, urljoin, urlsplit

from pydantic import BaseModel
from requests.certs import where as ca_bundle
from urllib3 import HTTPConnectionPool, HTTPSConnectionPool, Timeout
from urllib3.exceptions import HTTPError


USER_AGENT = "SiteLens"
MAX_PAGES = 12
MAX_DEPTH = 2
MAX_BODY_BYTES = 256 * 1024
MAX_ROBOTS_BYTES = 512 * 1024
MAX_URL_LENGTH = 2048
CRAWL_SECONDS = 20
REQUEST_SECONDS = 4
REDIRECTS = {301, 302, 303, 307, 308}
RobotRule = tuple[int, bool, re.Pattern[str]]


class SiteLensTargetError(ValueError):
    pass


class SitePage(BaseModel):
    path: str
    status: int | None = None
    title: str | None = None
    language: str | None = None
    canonical: str | None = None
    depth: int
    links: int = 0
    redirect: str | None = None
    note: str | None = None


class SiteInventory(BaseModel):
    target: str
    pages: list[SitePage]
    skipped_by_robots: int = 0
    limit_reached: bool = False
    notice: str | None = None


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
        self._in_title = False
        self.nofollow = False

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        href = attributes.get("href")
        relations = (attributes.get("rel") or "").lower().split()
        if tag == "html" and self.language is None:
            self.language = (attributes.get("lang") or "").strip()[:40] or None
        elif tag == "title" and not self.title:
            self._in_title = True
        elif tag == "base" and href and self.base is None:
            self.base = href
        elif tag == "link" and href and "canonical" in relations and self.canonical is None:
            self.canonical = href
        elif tag in ("a", "area") and href and "nofollow" not in relations:
            self.links.append(href)
        elif tag == "meta" and (attributes.get("name") or "").lower() in ("robots", USER_AGENT.lower()):
            directives = re.split(r"[\s,]+", (attributes.get("content") or "").lower())
            self.nofollow |= "nofollow" in directives or "none" in directives

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title.append(data)


def _fetch(
    pool: HTTPConnectionPool, authority: str, path: str, deadline: float, *, robots: bool = False,
) -> tuple[int, str | None, str | None, str | None]:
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
        content["Content-Type"] = response.headers.get("Content-Type", "application/octet-stream")
        if not 200 <= status < 300 or (not robots and content.get_content_type() not in ("text/html", "application/xhtml+xml")):
            return status, location, None, None
        if response.headers.get("Content-Encoding", "identity").lower() != "identity":
            return status, location, None, "Response uses an unsupported encoding."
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
        return status, location, decoded, "Response exceeded the size limit." if truncated else None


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
        status, location, body, note = _fetch(pool, authority, path, deadline, robots=True)
        if status in REDIRECTS and location:
            path = _same_origin_path(origin + path, location, origin)
            if path:
                continue
        if status in (404, 410):
            return []
        if body is not None and not note:
            return _parse_robots(body)
        break
    return None


def crawl_site(url: str) -> SiteInventory:
    candidate = url.strip()
    try:
        target = _normalize_url(candidate if "://" in candidate else f"https://{candidate}")
    except ValueError:
        raise SiteLensTargetError("Enter a valid HTTP or HTTPS website address without credentials, a query, or a custom port.") from None
    origin = f"{target.scheme}://{target.netloc}"
    result = SiteInventory(target=target.geturl(), pages=[])

    deadline = monotonic() + CRAWL_SECONDS
    with _open_pool(target) as pool:
        try:
            rules = _robots_rules(pool, target.netloc, origin, deadline)
        except (HTTPError, OSError):
            rules = None
        if rules is None:
            result.notice = "SiteLens could not read the site's robots.txt policy."
            return result

        pending = deque([(target.path, 0)])
        known = {target.path}
        while pending:
            path, depth = pending.popleft()
            if not _robots_allows(rules, path):
                result.skipped_by_robots += 1
                continue
            if len(result.pages) >= MAX_PAGES or monotonic() >= deadline:
                result.limit_reached = True
                break

            page = SitePage(path=path, depth=depth)
            result.pages.append(page)
            try:
                page.status, location, body, page.note = _fetch(pool, target.netloc, path, deadline)
            except (HTTPError, OSError):
                page.note = "The page could not be read."
                continue

            if page.status == 429:
                result.notice = "The site rate limited requests, so SiteLens stopped the crawl."
                break

            if page.status in REDIRECTS:
                page.redirect = _same_origin_path(origin + path, location or "", origin)
                if page.redirect is None:
                    page.note = "Redirect destination is outside the crawl scope or missing."
                elif page.redirect not in known:
                    known.add(page.redirect)
                    pending.appendleft((page.redirect, depth))

            if body is None:
                continue
            html = _NavigationParser()
            try:
                html.feed(body)
                html.close()
            except AssertionError:
                page.note = "The HTML was malformed and could not be fully read."
            page.title = " ".join("".join(html.title).split())[:180] or None
            page.language = html.language
            base = origin + path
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
            if html.nofollow:
                continue
            for linked_path in links:
                if linked_path in known:
                    continue
                if depth >= MAX_DEPTH:
                    result.limit_reached = True
                    break
                known.add(linked_path)
                pending.append((linked_path, depth + 1))

    if not result.pages and result.skipped_by_robots:
        result.notice = "The starting page is disallowed by robots.txt."
    return result
