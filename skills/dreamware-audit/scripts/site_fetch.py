#!/usr/bin/env python3
"""Opt-in SSRF-guarded shallow HTTP fetcher using Python stdlib only.

Security properties:
1. Accepts only http:// and https:// URLs with no embedded credentials.
2. Resolves DNS once via socket.getaddrinfo and refuses the target if ANY
   returned IP address is non-global (loopback, RFC1918, link-local, ULA,
   multicast, unspecified, reserved, shared/CGNAT, or IPv4-mapped non-global).
3. Pins each TCP/TLS connection directly to the vetted IP address while
   preserving the original hostname for HTTP Host and TLS SNI/certificate checks.
4. Disables automatic redirects (`follow=False`) and manually re-validates
   scheme, same-site boundary, and vetted global IP on every redirect hop.
5. Enforces strict caps: at most 6 pages (home + up to 5 role pages) plus
   robots.txt, sitemap.xml, and llms.txt; 2 MB per page; 10s socket timeout.
"""

from __future__ import annotations

from html.parser import HTMLParser
import http.client
import ipaddress
import re
import socket
import ssl
import time
from typing import Any, Callable
from urllib.parse import urljoin, urlparse


MAX_PAGES = 6
MAX_PAGE_BYTES = 2 * 1024 * 1024
MAX_AUX_BYTES = 1 * 1024 * 1024
MAX_CITED_HEAD_BYTES = 64 * 1024
DEFAULT_TIMEOUT_SECONDS = 10.0
DEFAULT_REQUEST_DEADLINE_SECONDS = 30.0
DEFAULT_SNAPSHOT_DEADLINE_SECONDS = 60.0
READ_CHUNK_BYTES = 65536
MAX_REDIRECTS = 5
USER_AGENT = (
    "dreamware-audit-skill/1.0 (+https://github.com/DreamwareDevelopment/open-dreamware)"
)

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

ROLE_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("privacy", re.compile(r"\b(?:privacy|privacy[-_ ]policy|your[-_ ]privacy)\b", re.I)),
    ("contact", re.compile(r"\b(?:contact|get[-_ ]started|book|schedule|demo|quote|consult|form|inquir)\b", re.I)),
    ("about", re.compile(r"\b(?:about|team|our[-_ ]story|leadership|company|who[-_ ]we[-_ ]are)\b", re.I)),
    ("services", re.compile(r"\b(?:services?|pricing|plans?|fees?|solutions?|products?|packages?|offerings?)\b", re.I)),
    ("reviews", re.compile(r"\b(?:reviews?|testimonials?|case[-_ ]stud|clients?|results|stories)\b", re.I)),
)


class FetchRefusal(ValueError):
    """Raised when a URL or redirect violates SSRF, scheme, or size guards."""


def _is_global_ip(raw_ip: str) -> bool:
    """Return True only when raw_ip is a globally routable unicast address."""
    try:
        ip = ipaddress.ip_address(raw_ip)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if not ip.is_global:
        return False
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False
    return True


def normalize_site_host(host: str) -> str:
    """Normalize a hostname for comparison (lowercase, strip trailing dot)."""
    cleaned = host.strip().lower().rstrip(".")
    if cleaned.startswith("www."):
        return cleaned[4:]
    return cleaned


def is_same_site(origin_host: str, candidate_host: str) -> bool:
    """Allow exact host, www alias, or direct subdomain of the origin host."""
    orig = normalize_site_host(origin_host)
    cand = normalize_site_host(candidate_host)
    if not orig or not cand:
        return False
    return cand == orig or cand.endswith("." + orig)


def validate_url_syntax(url: str) -> tuple[str, str, int, str]:
    """Validate URL syntax and return (scheme, host, port, path_and_query)."""
    if not isinstance(url, str) or not url.strip():
        raise FetchRefusal("URL must be a non-empty string.")
    parsed = urlparse(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise FetchRefusal(f"Unsupported URL scheme: {parsed.scheme!r}. Only http and https are allowed.")
    if parsed.username is not None or parsed.password is not None:
        raise FetchRefusal("URLs with embedded credentials are refused.")
    host = parsed.hostname
    if not host or any(ch.isspace() for ch in host):
        raise FetchRefusal("URL is missing a valid hostname.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise FetchRefusal("URL contains an invalid port.") from exc
    if port is None:
        port = 443 if scheme == "https" else 80
    if not (1 <= port <= 65535):
        raise FetchRefusal("URL port is out of range.")
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    return scheme, host.lower().rstrip("."), port, path


def resolve_and_vet_host(
    host: str,
    port: int,
    *,
    resolver: Callable[..., list[Any]] | None = None,
) -> str:
    """Resolve host once and refuse if ANY returned address is non-global.

    Returns the first vetted IP string for pinned socket dialing.
    """
    # Reject IP literals that are non-global before calling DNS.
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if not _is_global_ip(host):
            raise FetchRefusal(f"Refused non-global IP target: {host}")
        return host

    lookup = resolver or socket.getaddrinfo
    try:
        infos = lookup(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise FetchRefusal(f"DNS resolution failed for {host}: {type(exc).__name__}") from exc

    if not infos:
        raise FetchRefusal(f"DNS returned no addresses for {host}.")

    vetted: list[str] = []
    for info in infos:
        sockaddr = info[4]
        raw_ip = str(sockaddr[0])
        if not _is_global_ip(raw_ip):
            raise FetchRefusal(
                f"Refused target {host}: resolved to non-global address {raw_ip}."
            )
        if raw_ip not in vetted:
            vetted.append(raw_ip)

    if not vetted:
        raise FetchRefusal(f"No globally routable addresses found for {host}.")
    return vetted[0]


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection that dials a pre-vetted IP while preserving Host header."""

    def __init__(
        self,
        host: str,
        port: int,
        vetted_ip: str,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        super().__init__(host=host, port=port, timeout=timeout)
        self._vetted_ip = vetted_ip

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._vetted_ip, self.port), self.timeout, self.source_address
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials a pre-vetted IP with SNI/cert verification on host."""

    def __init__(
        self,
        host: str,
        port: int,
        vetted_ip: str,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        context: ssl.SSLContext | None = None,
    ) -> None:
        ctx = context or ssl.create_default_context()
        super().__init__(host=host, port=port, timeout=timeout, context=ctx)
        self._vetted_ip = vetted_ip

    def connect(self) -> None:
        raw_sock = socket.create_connection(
            (self._vetted_ip, self.port), self.timeout, self.source_address
        )
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise


def _read_response_body(
    resp: Any,
    *,
    host: str,
    path: str,
    max_bytes: int,
    deadline: float,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    sock: Any = None,
    clock: Callable[[], float] = time.monotonic,
) -> bytes:
    """Read an HTTP response body in chunks under a strict byte cap and wall-clock deadline."""
    chunks: list[bytes] = []
    total = 0
    read_fn = getattr(resp, "read1", None) or resp.read
    while total <= max_bytes:
        remaining = deadline - clock()
        if remaining <= 0:
            raise FetchRefusal(
                f"Response from {host}{path} exceeded the overall read deadline."
            )
        if sock is not None and hasattr(sock, "settimeout"):
            sock.settimeout(min(timeout, remaining))
        chunk = read_fn(min(READ_CHUNK_BYTES, max_bytes + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    if total > max_bytes:
        raise FetchRefusal(
            f"Response from {host}{path} exceeded the {max_bytes}-byte cap."
        )
    return b"".join(chunks)


def _single_pinned_request(
    scheme: str,
    host: str,
    port: int,
    path: str,
    vetted_ip: str,
    *,
    method: str = "GET",
    max_bytes: int = MAX_PAGE_BYTES,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    read_body: bool = True,
    deadline: float | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> tuple[int, dict[str, str], bytes]:
    """Perform one pinned HTTP/HTTPS request without following redirects."""
    effective_deadline = (
        deadline
        if deadline is not None
        else clock() + max(timeout * 3.0, DEFAULT_REQUEST_DEADLINE_SECONDS)
    )
    remaining = effective_deadline - clock()
    if remaining <= 0:
        raise FetchRefusal(
            f"Request to {host}{path} exceeded the overall read deadline."
        )
    conn_timeout = min(timeout, remaining)
    conn: http.client.HTTPConnection
    if scheme == "https":
        conn = _PinnedHTTPSConnection(host, port, vetted_ip, timeout=conn_timeout)
    else:
        conn = _PinnedHTTPConnection(host, port, vetted_ip, timeout=conn_timeout)
    try:
        headers = {
            "Host": host if port in (80, 443) else f"{host}:{port}",
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,text/plain;q=0.8,*/*;q=0.1",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        if method == "HEAD" or not read_body:
            body = b""
        else:
            body = _read_response_body(
                resp,
                host=host,
                path=path,
                max_bytes=max_bytes,
                deadline=effective_deadline,
                timeout=timeout,
                sock=conn.sock,
                clock=clock,
            )
        return resp.status, resp_headers, body
    finally:
        conn.close()


def fetch_url_guarded(
    url: str,
    *,
    origin_host: str | None = None,
    require_same_site: bool = True,
    method: str = "GET",
    max_bytes: int = MAX_PAGE_BYTES,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    max_redirects: int = MAX_REDIRECTS,
    read_body: bool = True,
    deadline: float | None = None,
    clock: Callable[[], float] = time.monotonic,
    resolver: Callable[..., list[Any]] | None = None,
    requester: Callable[..., tuple[int, dict[str, str], bytes]] | None = None,
) -> dict[str, Any]:
    """Fetch a single URL with pinned DNS vetting and manual redirect hops."""
    current_url = url
    base_origin = origin_host
    do_request = requester or _single_pinned_request
    effective_deadline = (
        deadline
        if deadline is not None
        else clock() + max(timeout * 3.0, DEFAULT_REQUEST_DEADLINE_SECONDS)
    )

    for hop in range(max_redirects + 1):
        if clock() >= effective_deadline:
            raise FetchRefusal(
                f"Fetch of {current_url} exceeded the overall read deadline."
            )
        scheme, host, port, path = validate_url_syntax(current_url)
        if base_origin is None:
            base_origin = host
        elif require_same_site and not is_same_site(base_origin, host):
            raise FetchRefusal(
                f"Refused off-site redirect/target {host!r} (origin: {base_origin!r})."
            )

        vetted_ip = resolve_and_vet_host(host, port, resolver=resolver)
        status, headers, body = do_request(
            scheme,
            host,
            port,
            path,
            vetted_ip,
            method=method,
            max_bytes=max_bytes,
            timeout=timeout,
            read_body=read_body,
            deadline=effective_deadline,
            clock=clock,
        )

        if status in REDIRECT_STATUSES:
            location = headers.get("location", "").strip()
            if not location:
                raise FetchRefusal(f"Redirect response ({status}) missing Location header.")
            if hop >= max_redirects:
                raise FetchRefusal(f"Exceeded maximum redirect hops ({max_redirects}).")
            next_url = urljoin(current_url, location)
            _, next_host, _, _ = validate_url_syntax(next_url)
            if require_same_site and not is_same_site(base_origin, next_host):
                raise FetchRefusal(
                    f"Refused off-site redirect from {base_origin!r} to {next_host!r}."
                )
            current_url = next_url
            continue

        return {
            "url": current_url,
            "host": host,
            "vetted_ip": vetted_ip,
            "status_code": status,
            "headers": headers,
            "body": body,
            "hops": hop,
        }

    raise FetchRefusal(f"Exceeded maximum redirect hops ({max_redirects}).")


class _LinkExtractor(HTMLParser):
    """Extract anchor hrefs and visible anchor text from raw HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._buf: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "a":
            attr_map = {k.lower(): (v or "") for k, v in attrs}
            href = attr_map.get("href", "").strip()
            if href and not href.startswith(("#", "mailto:", "tel:", "javascript:")):
                self._href = href
                self._buf = []

    def handle_data(self, data: str) -> None:
        if self._href is not None:
            self._buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._href is not None:
            text = re.sub(r"\s+", " ", "".join(self._buf)).strip()
            self.links.append((self._href, text))
            self._href = None
            self._buf = []


def select_role_urls(
    home_url: str,
    home_html: str,
    *,
    max_additional: int = MAX_PAGES - 1,
) -> list[tuple[str, str]]:
    """Select up to `max_additional` same-site role URLs from home HTML."""
    _, origin_host, _, _ = validate_url_syntax(home_url)
    parser = _LinkExtractor()
    parser.feed(home_html)
    parser.close()

    home_parsed = urlparse(home_url)
    home_norm = f"{home_parsed.scheme}://{home_parsed.netloc}{home_parsed.path or '/'}"

    picked: dict[str, str] = {}
    seen_urls: set[str] = {home_norm}

    for href, anchor_text in parser.links:
        if len(picked) >= max_additional:
            break
        resolved = urljoin(home_url, href)
        try:
            scheme, host, port, path = validate_url_syntax(resolved)
        except FetchRefusal:
            continue
        if not is_same_site(origin_host, host):
            continue
        clean_path = urlparse(resolved).path or "/"
        # Skip obvious binary/media assets
        if re.search(
            r"\.(?:pdf|png|jpe?g|gif|webp|svg|ico|css|js|xml|json|zip|mp4|mp3|woff2?)$",
            clean_path,
            re.I,
        ):
            continue
        canonical = f"{scheme}://{host}{'' if port in (80, 443) else f':{port}'}{clean_path}"
        if canonical in seen_urls:
            continue

        haystack = f"{clean_path} {anchor_text}"
        for role_name, pattern in ROLE_RULES:
            if role_name in picked:
                continue
            if pattern.search(haystack):
                picked[role_name] = canonical
                seen_urls.add(canonical)
                break

    return [(role, picked[role]) for role, _ in ROLE_RULES if role in picked][:max_additional]


def _decode_bytes(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def fetch_site_snapshot(
    start_url: str,
    *,
    max_pages: int = MAX_PAGES,
    max_page_bytes: int = MAX_PAGE_BYTES,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    snapshot_timeout: float | None = None,
    clock: Callable[[], float] = time.monotonic,
    resolver: Callable[..., list[Any]] | None = None,
    requester: Callable[..., tuple[int, dict[str, str], bytes]] | None = None,
) -> dict[str, Any]:
    """Perform a guarded shallow fetch (<=6 pages + robots/sitemap/llms)."""
    capped_pages = max(1, min(int(max_pages), MAX_PAGES))
    snapshot_deadline = clock() + (
        snapshot_timeout
        if snapshot_timeout is not None
        else max(timeout * 6.0, DEFAULT_SNAPSHOT_DEADLINE_SECONDS)
    )
    home_resp = fetch_url_guarded(
        start_url,
        require_same_site=True,
        max_bytes=max_page_bytes,
        timeout=timeout,
        deadline=snapshot_deadline,
        clock=clock,
        resolver=resolver,
        requester=requester,
    )
    if home_resp["status_code"] >= 400:
        raise FetchRefusal(
            f"Start URL returned HTTP {home_resp['status_code']}: {home_resp['url']}"
        )

    origin_url = home_resp["url"]
    origin_host = home_resp["host"]
    parsed_origin = urlparse(origin_url)
    site_root = f"{parsed_origin.scheme}://{parsed_origin.netloc}"

    home_html = _decode_bytes(home_resp["body"])
    pages: list[dict[str, Any]] = [
        {
            "label": parsed_origin.path or "/",
            "url": origin_url,
            "role": "home",
            "status_code": home_resp["status_code"],
            "html": home_html,
        }
    ]

    fetch_notes: list[str] = [
        "Live shallow fetch inspected raw HTTP HTML without executing JavaScript."
    ]

    # Fetch auxiliary root discovery files best-effort under the same SSRF guard.
    aux_texts: dict[str, str | None] = {
        "robots_txt": None,
        "sitemap_xml": None,
        "llms_txt": None,
    }
    aux_map = (
        ("robots_txt", "/robots.txt"),
        ("sitemap_xml", "/sitemap.xml"),
        ("llms_txt", "/llms.txt"),
    )
    for key, rel_path in aux_map:
        if clock() >= snapshot_deadline:
            fetch_notes.append(
                "Stopped auxiliary discovery fetches after reaching the overall snapshot deadline."
            )
            break
        try:
            resp = fetch_url_guarded(
                site_root + rel_path,
                origin_host=origin_host,
                require_same_site=True,
                max_bytes=MAX_AUX_BYTES,
                timeout=timeout,
                deadline=snapshot_deadline,
                clock=clock,
                resolver=resolver,
                requester=requester,
            )
            if 200 <= resp["status_code"] < 300:
                aux_texts[key] = _decode_bytes(resp["body"])
        except (FetchRefusal, OSError, http.client.HTTPException):
            aux_texts[key] = None

    # Fetch up to (capped_pages - 1) role pages from same-site home links.
    role_targets = select_role_urls(
        origin_url, home_html, max_additional=capped_pages - 1
    )
    for role_name, role_url in role_targets:
        if len(pages) >= capped_pages:
            break
        if clock() >= snapshot_deadline:
            fetch_notes.append(
                "Stopped role page fetches after reaching the overall snapshot deadline."
            )
            break
        try:
            resp = fetch_url_guarded(
                role_url,
                origin_host=origin_host,
                require_same_site=True,
                max_bytes=max_page_bytes,
                timeout=timeout,
                deadline=snapshot_deadline,
                clock=clock,
                resolver=resolver,
                requester=requester,
            )
        except (FetchRefusal, OSError, http.client.HTTPException) as exc:
            fetch_notes.append(f"Skipped {role_name} candidate ({role_url}): {exc}")
            continue
        if not (200 <= resp["status_code"] < 300):
            fetch_notes.append(
                f"Skipped {role_name} candidate ({role_url}): HTTP {resp['status_code']}"
            )
            continue
        content_type = resp["headers"].get("content-type", "").lower()
        if content_type and "html" not in content_type and "xhtml" not in content_type:
            continue
        rel_label = urlparse(resp["url"]).path or f"/{role_name}"
        pages.append(
            {
                "label": rel_label,
                "url": resp["url"],
                "role": role_name,
                "status_code": resp["status_code"],
                "html": _decode_bytes(resp["body"]),
            }
        )

    return {
        "origin_url": origin_url,
        "host": origin_host,
        "pages": pages,
        "robots_txt": aux_texts["robots_txt"],
        "sitemap_xml": aux_texts["sitemap_xml"],
        "llms_txt": aux_texts["llms_txt"],
        "warnings": fetch_notes,
    }


def check_cited_url(
    url: str,
    *,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    clock: Callable[[], float] = time.monotonic,
    resolver: Callable[..., list[Any]] | None = None,
    requester: Callable[..., tuple[int, dict[str, str], bytes]] | None = None,
) -> dict[str, Any]:
    """Check whether a cited URL resolves cleanly under SSRF global-IP guards."""
    try:
        resp = fetch_url_guarded(
            url,
            require_same_site=False,
            method="HEAD",
            max_bytes=MAX_CITED_HEAD_BYTES,
            timeout=timeout,
            read_body=False,
            clock=clock,
            resolver=resolver,
            requester=requester,
        )
        if resp["status_code"] in (405, 501):
            resp = fetch_url_guarded(
                url,
                require_same_site=False,
                method="GET",
                max_bytes=MAX_CITED_HEAD_BYTES,
                timeout=timeout,
                read_body=False,
                clock=clock,
                resolver=resolver,
                requester=requester,
            )
    except (FetchRefusal, OSError, http.client.HTTPException) as exc:
        return {
            "url": url,
            "alive": False,
            "status_code": None,
            "error": str(exc),
        }

    status = resp["status_code"]
    return {
        "url": url,
        "alive": 200 <= status < 400,
        "status_code": status,
        "error": None if 200 <= status < 400 else f"HTTP {status}",
    }
