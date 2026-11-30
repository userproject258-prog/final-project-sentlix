import asyncio
import socket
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
    return HTTPResponse(
        body=BytesIO(body.encode()),
        status=status,
        headers={"Content-Type": content_type, **(headers or {})},
        preload_content=False,
    )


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
        return self.responses[url]

    def close(self):
        self.closed = True


def test_inventory_follows_published_links_and_respects_scope(monkeypatch):
    pool = SitePool({
        "/robots.txt": response("User-agent: *\nDisallow: /private/\n", content_type="text/plain"),
        "/": response("""
            <html lang="en"><head><title>Support &amp; Docs</title>
            <base href="http://["/><link rel="canonical" href="home"></head><body>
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
    assert urlsplit(pages["/"].canonical).path == "/home"
    assert pages["/"].depth == 0
    assert pages["/"].links
    assert pages["/docs"].status == 301
    assert urlsplit(pages["/docs"].redirect).path == "/guide"
    assert pages["/guide"].title == "Getting started"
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


def test_inventory_limits_link_depth(monkeypatch):
    responses = {
        "/robots.txt": response(content_type="text/plain"),
        "/": response('<a href="/page-1">Next</a>'),
    }
    for number in range(1, 33):
        responses[f"/page-{number}"] = response(f'<a href="/page-{number + 1}">Next</a>')
    pool = SitePool(responses)
    monkeypatch.setattr(site_lens, "_open_pool", lambda target: pool)

    result = site_lens.crawl_site("https://example.test/")

    assert [page.depth for page in result.pages] == list(range(len(result.pages)))
    assert 1 < len(result.pages) < 32
    assert "/page-32" not in pool.requests
    assert result.limit_reached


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


def test_site_lens_api_requires_authentication_and_returns_inventory(monkeypatch):
    import app.main as main

    async def run_inline(handler, *args, **kwargs):
        return handler(*args, **kwargs)

    # This test uses an in-memory HTTP fixture and needs no AnyIO worker thread.
    monkeypatch.setattr("fastapi.routing.run_in_threadpool", run_inline)
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    SQLModel.metadata.create_all(engine)
    monkeypatch.setattr(main, "engine", engine)
    pool = SitePool({
        "/robots.txt": response(status=404),
        "/": response("<title>Documentation</title>"),
    })
    monkeypatch.setattr(site_lens, "_open_pool", lambda target: pool)

    try:
        with Session(engine) as session:
            user = User(email="analyst@example.test", name="Analyst", hashed_password="unused")
            session.add(user)
            session.commit()
            token = main.create_auth_session(session, user.id)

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
                return await client.post(endpoint, json=url, headers=headers)

        result = asyncio.run(exercise())
        assert result.status_code == 200
        inventory = result.json()
        assert inventory["target"].rstrip("/") == "https://example.test"
        assert len(inventory["pages"]) == 1
        assert inventory["pages"][0]["title"] == "Documentation"
    finally:
        engine.dispose()
