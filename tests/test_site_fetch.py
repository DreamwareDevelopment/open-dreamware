"""Pure-stdlib unit tests for SSRF-guarded shallow fetcher (site_fetch.py)."""

from __future__ import annotations

from pathlib import Path
import socket
import sys
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "skills" / "dreamware-audit" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import site_fetch  # noqa: E402


def _addrinfo(ip: str, port: int = 443) -> list[tuple[object, ...]]:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    return [(family, socket.SOCK_STREAM, 6, "", (ip, port))]


class TestSiteFetch(unittest.TestCase):
    def test_ssrf_refuses_non_global_ips(self) -> None:
        non_global_ips = (
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.5",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        )
        for bad_ip in non_global_ips:
            with self.subTest(ip=bad_ip):
                with self.assertRaises(site_fetch.FetchRefusal):
                    site_fetch.resolve_and_vet_host(
                        "internal.example.com",
                        443,
                        resolver=lambda h, p, type=0, _ip=bad_ip: _addrinfo(_ip, p),
                    )
                with self.assertRaises(site_fetch.FetchRefusal):
                    site_fetch.resolve_and_vet_host(bad_ip, 443)

        # Mixed DNS answer (one public + one private) must still refuse.
        def mixed_dns(host: str, port: int, type: int = 0) -> list[tuple[object, ...]]:
            return _addrinfo("93.184.216.34", port) + _addrinfo("10.0.0.5", port)

        with self.assertRaises(site_fetch.FetchRefusal):
            site_fetch.resolve_and_vet_host("dual.example.com", 443, resolver=mixed_dns)

        # Public globally routable IP passes and is returned for socket pinning.
        vetted = site_fetch.resolve_and_vet_host(
            "example.com",
            443,
            resolver=lambda h, p, type=0: _addrinfo("93.184.216.34", p),
        )
        self.assertEqual(vetted, "93.184.216.34")

    def test_scheme_and_credentials_refused(self) -> None:
        for bad_url in (
            "file:///etc/passwd",
            "ftp://example.com/file",
            "javascript:alert(1)",
            "https://user:secret@example.com/",
            "",
        ):
            with self.subTest(url=bad_url):
                with self.assertRaises(site_fetch.FetchRefusal):
                    site_fetch.validate_url_syntax(bad_url)

    def test_offsite_redirect_refused(self) -> None:
        requested_hosts: list[str] = []

        def fake_dns(host: str, port: int, type: int = 0) -> list[tuple[object, ...]]:
            return _addrinfo("93.184.216.34", port)

        def fake_requester(
            scheme: str,
            host: str,
            port: int,
            path: str,
            vetted_ip: str,
            **kwargs: object,
        ) -> tuple[int, dict[str, str], bytes]:
            requested_hosts.append(host)
            if host == "example.com":
                return 302, {"location": "https://other-domain.org/landing"}, b""
            return 200, {"content-type": "text/html"}, b"<html><body>Offsite</body></html>"

        with self.assertRaisesRegex(site_fetch.FetchRefusal, "off-site"):
            site_fetch.fetch_url_guarded(
                "https://example.com/",
                require_same_site=True,
                resolver=fake_dns,
                requester=fake_requester,
            )
        self.assertEqual(requested_hosts, ["example.com"])

    def test_redirect_to_private_ip_refused_and_same_site_allowed(self) -> None:
        def dns_map(host: str, port: int, type: int = 0) -> list[tuple[object, ...]]:
            if host == "ssrf.example.com":
                return _addrinfo("169.254.169.254", port)
            return _addrinfo("93.184.216.34", port)

        def redirect_to_ssrf(
            scheme: str,
            host: str,
            port: int,
            path: str,
            vetted_ip: str,
            **kwargs: object,
        ) -> tuple[int, dict[str, str], bytes]:
            if host == "example.com":
                return 301, {"location": "https://ssrf.example.com/meta"}, b""
            return 200, {"content-type": "text/html"}, b"<html><body>Secret</body></html>"

        with self.assertRaisesRegex(site_fetch.FetchRefusal, "non-global"):
            site_fetch.fetch_url_guarded(
                "https://example.com/",
                require_same_site=True,
                resolver=dns_map,
                requester=redirect_to_ssrf,
            )

        seen_ips: list[str] = []

        def same_site_hop(
            scheme: str,
            host: str,
            port: int,
            path: str,
            vetted_ip: str,
            **kwargs: object,
        ) -> tuple[int, dict[str, str], bytes]:
            seen_ips.append(vetted_ip)
            if host == "example.com":
                return 301, {"location": "https://www.example.com/home"}, b""
            return 200, {"content-type": "text/html"}, b"<html><body><h1>Home</h1></body></html>"

        resp = site_fetch.fetch_url_guarded(
            "https://example.com/",
            require_same_site=True,
            resolver=dns_map,
            requester=same_site_hop,
        )
        self.assertEqual(resp["status_code"], 200)
        self.assertEqual(resp["host"], "www.example.com")
        self.assertEqual(resp["hops"], 1)
        self.assertEqual(seen_ips, ["93.184.216.34", "93.184.216.34"])

    def test_shallow_snapshot_caps_at_six_pages_and_reads_aux(self) -> None:
        home_html = (
            "<!doctype html><html><body><h1>Home</h1>"
            '<a href="/privacy">Privacy Policy</a>'
            '<a href="/contact">Contact Us</a>'
            '<a href="/about">About Us</a>'
            '<a href="/services">Services & Pricing</a>'
            '<a href="/reviews">Client Reviews</a>'
            '<a href="/extra-1">Extra Page 1</a>'
            '<a href="/extra-2">Extra Page 2</a>'
            '<a href="https://offsite.org/privacy">Offsite Privacy</a>'
            "</body></html>"
        ).encode("utf-8")

        routes = {
            "/": (200, {"content-type": "text/html"}, home_html),
            "/robots.txt": (200, {"content-type": "text/plain"}, b"User-agent: *\nAllow: /\n"),
            "/sitemap.xml": (
                200,
                {"content-type": "application/xml"},
                b'<urlset><url><loc>https://example.com/</loc></url></urlset>',
            ),
            "/llms.txt": (200, {"content-type": "text/plain"}, b"# Example\n"),
            "/privacy": (200, {"content-type": "text/html"}, b"<html><body><h1>Privacy</h1></body></html>"),
            "/contact": (200, {"content-type": "text/html"}, b"<html><body><h1>Contact</h1></body></html>"),
            "/about": (200, {"content-type": "text/html"}, b"<html><body><h1>About</h1></body></html>"),
            "/services": (200, {"content-type": "text/html"}, b"<html><body><h1>Services</h1></body></html>"),
            "/reviews": (200, {"content-type": "text/html"}, b"<html><body><h1>Reviews</h1></body></html>"),
        }

        def fake_dns(host: str, port: int, type: int = 0) -> list[tuple[object, ...]]:
            return _addrinfo("93.184.216.34", port)

        def fake_requester(
            scheme: str,
            host: str,
            port: int,
            path: str,
            vetted_ip: str,
            **kwargs: object,
        ) -> tuple[int, dict[str, str], bytes]:
            return routes.get(path, (404, {"content-type": "text/plain"}, b"Not found"))

        snap = site_fetch.fetch_site_snapshot(
            "https://example.com/",
            resolver=fake_dns,
            requester=fake_requester,
        )
        self.assertEqual(len(snap["pages"]), 6)
        self.assertIsNotNone(snap["robots_txt"])
        self.assertIsNotNone(snap["sitemap_xml"])
        self.assertIsNotNone(snap["llms_txt"])
        self.assertTrue(any("without executing JavaScript" in w for w in snap["warnings"]))

    def test_check_cited_url_refuses_private_and_handles_405_fallback(self) -> None:
        bad = site_fetch.check_cited_url(
            "http://127.0.0.1/secret",
            resolver=lambda h, p, type=0: _addrinfo("127.0.0.1", p),
        )
        self.assertFalse(bad["alive"])
        self.assertIn("non-global", bad["error"])

        methods: list[str] = []

        def fake_req(
            scheme: str,
            host: str,
            port: int,
            path: str,
            vetted_ip: str,
            method: str = "GET",
            **kwargs: object,
        ) -> tuple[int, dict[str, str], bytes]:
            methods.append(method)
            if method == "HEAD":
                return 405, {}, b""
            return 200, {}, b"ok"

        ok = site_fetch.check_cited_url(
            "https://example.com/doc",
            resolver=lambda h, p, type=0: _addrinfo("93.184.216.34", p),
            requester=fake_req,
        )
        self.assertTrue(ok["alive"])
        self.assertEqual(methods, ["HEAD", "GET"])


if __name__ == "__main__":
    unittest.main()
