# Security Policy

## Security Posture

`open-dreamware` (`dreamware-audit`) is designed to run safely inside local developer
and coding-agent environments:

- **Offline by default:** `--path` audits local HTML files and directories with zero
  network calls and zero API keys.
- **Read-only by default:** The skill never modifies audited HTML snapshots or site
  repositories. `--output` uses atomic creation (`mkstemp` + `os.link`) and refuses to
  overwrite existing files or write inside the snapshot directory.
- **SSRF-guarded live fetch (`--url` and `--check-cited-urls`):**
  - Only `http://` and `https://` schemes without embedded credentials are permitted.
  - DNS is resolved once before connecting, and targets are refused if ANY returned IP
    is non-global (loopback, RFC1918 private ranges, link-local including cloud
    metadata ranges, ULA, multicast, reserved, unspecified, or IPv4-mapped non-global).
  - TCP and TLS sockets pin directly to the vetted IP while preserving the original
    `Host` header and TLS SNI / certificate verification.
  - Automatic redirect following is disabled; each hop re-validates scheme, same-site
    boundaries (for `--url`), and vetted global IPs (at most 5 redirects).
  - Hard resource caps apply: at most 6 pages per site fetch, 2 MB per page, 1 MB for
    auxiliary files (`robots.txt`, `sitemap.xml`, `llms.txt`), and a 10-second socket
    timeout.
- **Untrusted content isolation:** Audited page text is treated strictly as untrusted
  data and Markdown control characters are escaped in rendered reports.

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories on
`DreamwareDevelopment/open-dreamware` rather than opening a public issue. Include
reproduction steps, affected Python version, and any relevant test fixture.
