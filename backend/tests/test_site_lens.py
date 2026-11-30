import asyncio
import socket
from contextlib import contextmanager
from io import BytesIO
from urllib.parse import urlsplit

import httpx
import pytest
from sqlalchemy.pool import StaticPool
from sqlmodel import Session, SQLModel, create_engine
from urllib3.response import HTTPResponse
from urllib3.util import connection

from app.devsecops import site_lens
from app.models.core import User


def response(body="", *, status=200, content_type="text/html", headers=None):
    def make_response():
        return HTTPResponse(
            body=BytesIO(body.encode()),
            status=status,
            headers={"Content-Type": content_type, **(headers or {})},
            preload_content=False,
        )

    return make_response


@pytest.fixture(autouse=True)
def disable_request_pacing(monkeypatch):
    monkeypatch.setattr(site_lens, "MIN_REQUEST_INTERVAL", 0)


class SitePool:
    def __init__(self, responses):
        self.responses = responses
        self.requests = []
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, exc_type, error, traceback):
        self.close()

    def urlopen(self, method, url, **kwargs):
        assert method == "GET"
        assert kwargs["redirect"] is False
        self.requests.append(url)
        return self.responses[url]()

    def close(self):
        self.closed = True


def test_inventory_follows_published_links_and_respects_scope(monkeypatch):
    pool = SitePool({
        "/robots.txt": response("User-agent: *\nDisallow: /private/\n", content_type="text/plain"),
        "/": response("""
            <html lang="en"><head><title>Support &amp; Docs</title>
            <meta name="description" content="Guides &amp; examples">
            <base href="http://["/><link rel="canonical" href="home"></head><body>
            <h1>Support <span>and documentation</span></h1>
            <a href="docs#start">Docs</a><a href="docs#api">API</a>
            <a href="/private/draft">Draft</a>
            <a href="/search?q=docs">Search</a>
            <a href="https://other.example.test/about">External</a>
            <a href="/out">External redirect</a>
            <form action="/subscribe" method="post"><button>Subscribe</button></form>
            </body></html>
        """),
        "/docs": response(status=301, headers={"Location": "/guide"}),
        "/out": response(status=302, headers={"Location": "https://other.example.test/away"}),
        "/guide": response("<title>Getting started</title>"),
    })
    monkeypatch.setattr(site_lens, "_open_pool", lambda target: pool)

    result = site_lens.crawl_site("https://example.test/")

    assert pool.requests[:2] == ["/robots.txt", "/"]
    assert set(pool.requests[2:]) == {"/docs", "/out", "/guide"}
    assert len(pool.requests) == 5
    assert pool.closed
    pages = {page.path: page for page in result.pages}
    assert set(pages) == {"/", "/docs", "/out", "/guide"}
    assert pages["/"].title == "Support & Docs"
    assert pages["/"].language == "en"
    assert pages["/"].description == "Guides & examples"
    assert pages["/"].heading == "Support and documentation"
    assert pages["/"].content_type == "text/html"
    assert pages["/"].found_on is None
    assert urlsplit(pages["/"].canonical).path == "/home"
    assert pages["/"].depth == 0
    assert pages["/"].links
    assert pages["/docs"].status == 301
    assert pages["/docs"].found_on == "/"
    assert urlsplit(pages["/docs"].redirect).path == "/guide"
    assert pages["/guide"].title == "Getting started"
    assert pages["/guide"].found_on == "/docs"
    assert result.skipped_by_robots
    assert not result.limit_reached


def test_inventory_honors_crawler_specific_robots_patterns(monkeypatch):
    pool = SitePool({
        "/robots.txt": response("""
            User-agent: *
            Disallow: /

            User-agent: sitelens
            Disallow: /docs/*/draft$
            Allow: /docs/public/draft$
        """, content_type="text/plain"),
        "/": response("""
            <a href="/docs/team/draft">Team draft</a>
            <a href="/docs/team/draft/archive">Team draft archive</a>
            <a href="/docs/public/draft">Public draft</a>
        """),
        "/docs/team/draft/archive": response(),
        "/docs/public/draft": response(),
    })
    monkeypatch.setattr(site_lens, "_open_pool", lambda target: pool)

    result = site_lens.crawl_site("https://example.test/")

    assert pool.requests == ["/robots.txt", "/", "/docs/team/draft/archive", "/docs/public/draft"]
    assert result.skipped_by_robots == 1


def linked_site(page_count):
    paths = ["/"] + [f"/page-{number}" for number in range(1, page_count)]
    responses = {
        "/robots.txt": response("User-agent: *\nDisallow: /draft", content_type="text/plain"),
    }
    for index, path in enumerate(paths):
        next_path = paths[(index + 1) % len(paths)]
        responses[path] = response(
            f'<title>Documentation</title><a href="{next_path}">Next</a><a href="/draft">Draft</a>',
        )
    return paths, responses


def test_inventory_continues_beyond_first_batch_and_deduplicates_cycles(monkeypatch):
    paths, responses = linked_site(37)
    pool = SitePool(responses)
    monkeypatch.setattr(site_lens, "_open_pool", lambda target: pool)

    crawl = site_lens.SiteCrawl("https://example.test/")
    batch = 0
    pages = []
    for _ in range(len(paths)):
        result = crawl.next_batch(batch)
        pages.extend(result.pages)
        if result.next_batch is None:
            break
        assert result.next_batch == batch + 1
        assert result.pending_pages > 0
        batch = result.next_batch
    else:
        pytest.fail("A finite navigation queue should finish")

    assert batch > 0
    assert [page.path for page in pages] == paths
    assert [page.depth for page in pages] == list(range(len(paths)))
    assert [page.found_on for page in pages] == [None, *paths[:-1]]
    assert [path for path in pool.requests if path != "/robots.txt"] == paths
    assert result.skipped_by_robots == 1
    assert result.pending_pages == 0
    assert not result.limit_reached


def test_inventory_resumes_when_a_batch_runs_out_of_time(monkeypatch):
    now = 0.0
    monkeypatch.setattr(site_lens, "monotonic", lambda: now)
    first_document = response('<a href="/next">Next</a>')

    @contextmanager
    def first_page():
        nonlocal now
        with first_document() as document:
            yield document
        now += site_lens.BATCH_SECONDS

    pool = SitePool({
        "/robots.txt": response(status=404),
        "/": first_page,
        "/next": response("<title>Next page</title>"),
    })
    monkeypatch.setattr(site_lens, "_open_pool", lambda target: pool)

    crawl = site_lens.SiteCrawl("https://example.test/")
    first = crawl.next_batch(0)
    assert pool.requests == ["/robots.txt", "/"]
    assert [page.path for page in first.pages] == ["/"]
    assert first.pending_pages == 1
    assert first.next_batch == 1

    second = crawl.next_batch(first.next_batch)
    assert [page.path for page in second.pages] == ["/next"]
    assert second.pages[0].found_on == "/"
    assert second.pending_pages == 0
    assert second.next_batch is None


def test_inventory_reports_truncated_page_content(monkeypatch):
    prefix = '<a href="/next">Next</a>'
    monkeypatch.setattr(site_lens, "MAX_BODY_BYTES", len(prefix))
    pool = SitePool({
        "/robots.txt": response(status=404),
        "/": response(prefix + '<a href="/later">Later</a>'),
        "/next": response(),
    })
    monkeypatch.setattr(site_lens, "_open_pool", lambda target: pool)

    result = site_lens.crawl_site("https://example.test/")

    assert [page.path for page in result.pages] == ["/", "/next"]
    assert result.pages[0].note == "Response exceeded the size limit."


def test_inventory_stops_on_site_rate_limiting(monkeypatch):
    pool = SitePool({
        "/robots.txt": response(status=404),
        "/": response('<a href="/busy">First</a><a href="/next">Next</a>'),
        "/busy": response(status=429),
    })
    monkeypatch.setattr(site_lens, "_open_pool", lambda target: pool)

    result = site_lens.crawl_site("https://example.test/")

    assert pool.requests == ["/robots.txt", "/", "/busy"]
    assert [page.status for page in result.pages] == [200, 429]
    assert result.next_batch is None
    assert result.notice


@pytest.mark.parametrize("addresses", [
    ["127.0.0.1"],
    ["169.254.169.254"],
    ["8.8.8.8", "10.1.2.3"],
])
def test_inventory_rejects_nonpublic_dns_answers_before_connecting(monkeypatch, addresses):
    def resolve(host, port, *args, **kwargs):
        assert host == "example.test"
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, port))
                for address in addresses]

    def reject_connection(*args, **kwargs):
        pytest.fail("SiteLens attempted to connect before rejecting a nonpublic DNS answer")

    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    monkeypatch.setattr(connection, "create_connection", reject_connection)

    with pytest.raises(site_lens.SiteLensTargetError):
        site_lens.crawl_site("https://example.test/")


def test_https_pool_keeps_original_identity_on_pinned_public_address(monkeypatch):
    address = "93.184.215.14"

    def resolve(host, port, *, type):
        assert (host, port, type) == ("example.test", 443, socket.SOCK_STREAM)
        return [(socket.AF_INET, type, socket.IPPROTO_TCP, "", (address, port))]

    monkeypatch.setattr(socket, "getaddrinfo", resolve)

    with site_lens._open_pool(urlsplit("https://example.test/")) as pool:
        assert pool.host == address
        assert pool.port == 443
        assert pool.conn_kw["server_hostname"] == "example.test"
        assert pool.assert_hostname == "example.test"


def test_site_lens_api_keeps_continuations_with_the_owner_and_replays_a_batch(monkeypatch):
    import app.main as main
    from app.devsecops import service

    async def run_inline(handler, *args, **kwargs):
        return handler(*args, **kwargs)

    # This test uses an in-memory HTTP fixture and needs no AnyIO worker thread.
    monkeypatch.setattr("fastapi.routing.run_in_threadpool", run_inline)
    monkeypatch.setattr(site_lens, "_crawls_by_owner", {})
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    SQLModel.metadata.create_all(engine)
    monkeypatch.setattr(main, "engine", engine)
    monkeypatch.setattr(service, "engine", engine)

    async def test_session():
        with Session(engine) as session:
            yield session

    monkeypatch.setitem(main.app.dependency_overrides, main.get_session, test_session)
    _, responses = linked_site(37)
    responses.update({
        "/": response('<title>Documentation</title><a href="/missing">Missing</a><a href="/page-1">Next</a>'),
        "/page-36": response('<a href="/delisted">Delisted</a><a href="/busy">Busy</a>'),
        "/missing": response(status=404),
        "/delisted": response(status=410),
        "/busy": response(status=503),
    })
    pool = SitePool(responses)
    monkeypatch.setattr(site_lens, "_open_pool", lambda target: pool)

    try:
        with Session(engine) as session:
            user = User(email="analyst@example.test", name="Analyst", hashed_password="unused")
            other_user = User(email="other@example.test", name="Other analyst", hashed_password="unused")
            session.add_all([user, other_user])
            session.commit()
            token = main.create_auth_session(session, user.id)
            other_token = main.create_auth_session(session, other_user.id)

        async def exercise():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://test") as client:
                endpoint = "/api/devsecops/site-lens"
                url = {"url": "https://example.test/"}
                denied = await client.post(endpoint, json=url)
                assert denied.status_code == 401
                assert not pool.requests
                headers = {"Authorization": f"Bearer {token}"}
                invalid = await client.post(endpoint, json={"url": "file:///etc/passwd"}, headers=headers)
                assert invalid.status_code == 400
                assert not pool.requests
                result = await client.post(endpoint, json=url, headers=headers)
                assert result.status_code == 200
                inventory = result.json()
                assert inventory["target"].rstrip("/") == "https://example.test"
                assert inventory["pages"][0]["title"] == "Documentation"
                assert isinstance(inventory["next_batch"], int)
                first_findings = (await client.get("/api/devsecops/findings", headers=headers)).json()["findings"]
                assert [finding["target"] for finding in first_findings] == ["https://example.test/missing"]

                next_endpoint = f"{endpoint}/{inventory['crawl_id']}/continue"
                batch = {"batch": inventory["next_batch"]}
                initial_requests = list(pool.requests)
                denied = await client.post(next_endpoint, json=batch)
                assert denied.status_code == 401
                other_headers = {"Authorization": f"Bearer {other_token}"}
                forbidden = await client.post(next_endpoint, json=batch, headers=other_headers)
                assert forbidden.status_code in (403, 404)
                assert pool.requests == initial_requests

                continued = await client.post(next_endpoint, json=batch, headers=headers)
                assert continued.status_code == 200
                continued_paths = {page["path"] for page in continued.json()["pages"]}
                assert continued_paths
                assert continued_paths.isdisjoint(page["path"] for page in inventory["pages"])
                requests_after_continue = list(pool.requests)
                replayed = await client.post(next_endpoint, json=batch, headers=headers)
                assert replayed.status_code == 200
                assert replayed.json() == continued.json()
                assert pool.requests == requests_after_continue

                findings = (await client.get("/api/devsecops/findings", headers=headers)).json()["findings"]
                assert len(findings) == 2
                by_target = {finding["target"]: finding for finding in findings}
                delisted = by_target["https://example.test/delisted"]
                assert delisted["severity"] == "INFO"
                assert delisted["run_id"] == f"SITELENS-{inventory['crawl_id']}"
                assert "HTTP 410" in delisted["evidence"] and "https://example.test/page-36" in delisted["evidence"]
                assert (await client.get("/api/risk", headers=headers)).json()["breakdown"]["audit_risk"] == 0
                assert (await client.get("/api/alerts", headers=headers)).json()["alerts"] == []

                resolved = await client.post(f"/api/devsecops/findings/{delisted['id']}/resolve", headers=headers)
                assert resolved.json()["resolved_observations"] == 1
                findings = (await client.get("/api/devsecops/findings", headers=headers)).json()["findings"]
                assert next(finding for finding in findings if finding["id"] == delisted["id"])["status"] == "Resolved"

        asyncio.run(exercise())
    finally:
        engine.dispose()
