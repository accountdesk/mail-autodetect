# Changelog

## [0.5.0] - 2026-11-29

Security release. All users should upgrade.

### Security
- SSRF guard (HTTP): host names that curl and PHP read differently no longer
  bypass the address check and the pin — percent-encoded hosts, IDN characters,
  a trailing dot (DNS rebinding), numeric IPv4 forms and IPv6 zone ids. `SafeHttp`
  now accepts plain ASCII host names and IP literals only, rebuilds the request
  URL from the checked parts and compares the peer address after connecting.
- SSRF guard (TCP probes): IPv6 literals such as `0:25::1` passed the address
  check but were connected as host `0`, port `25` (localhost). Probes now accept
  host names only.
- Address check: IPv6 outside `2000::/3` is refused; added `2001::/23`,
  `3fff::/20` and the Azure platform address `168.63.129.16`.
- Results are validated: `host` must be a host name (no IP literals, no
  `localhost`, no special characters), `port` 1–65535, `auth` a plain token.
  The ProtonMail entry that returned `127.0.0.1` is removed.
- Known-MX detection matches the provider's domain or a subdomain of it
  instead of any substring (`mx.cobweb.de` is not `web.de`).
- XML responses with a DTD are refused (entity expansion could use gigabytes
  of memory outside `memory_limit`); `LIBXML_NONET`; HTTP responses are capped
  at 256 KiB and 20 servers per document.
- One `autoDetect()` call is bounded: time budget (`timeout_total`, default
  30 s), at most 3 MX hosts, 10 DNS lookups and 5 hosts from SPF, 32 TCP probes
  per batch. Previously a single call could run for minutes and open thousands
  of connections.
- Redirects: `https` no longer redirects to `http`, a POST body (the email
  address in Autodiscover requests) is not sent to another origin, only
  301/302/303/307/308 are followed.
- Unknown `socketType` values are no longer treated as "no encryption"; the
  candidate is dropped.
- The email address is no longer logged; control characters are removed from
  log context.

### Changed (may need attention when upgrading)
- `autoDetect()` returns an empty result for input that is not an email
  address or a host name with a dot (IP addresses, `localhost`, special
  characters, non-strings) instead of throwing or querying odd names.
- Candidates without transport encryption (`ssl => 'plain'`, SMTP port 25) are
  only returned with the new option `allow_plain` (score capped at 30).
- `http://autoconfig.domain/...` is only fetched with the new option
  `allow_insecure_http` (source `domain_autoconfig_http`, score 60).
- Deduplication also keys on `ssl`; the same source reporting a server twice
  no longer earns the +5 bonus.
- The cache is emptied at the start of every `autoDetect()` call.
- SPF records are parsed term by term (`a`, `mx`, `include` only; macros, IP
  literals and CIDR suffixes are no longer taken for host names).
- SRV records: lowest priority value wins, target `.` is ignored.
- `%EMAILDOMAIN%` in autoconfig host names is replaced with the domain.
- New `SafeHttp::ipInList()` and `SafeHttp::setDeadline()`; `SafeHttp::check()`
  also returns the normalized `url`. `trusted_ips` match any spelling of an address.
- `composer.json`: requires ext-openssl, ext-filter and ext-libxml; `version`
  field removed (the Git tag is the version); tests, demo and CI files are no
  longer part of the dist archive.

### Fixed
- `demo.php` loads `SafeHttp.php` and only runs on the command line.
- TCP probes: the connect window no longer shrinks while host names are being
  resolved; no busy loop during TLS handshakes.

## [0.4.0] - 2026-10-23
- Security: HTTP requests (autoconfig, ISPDB, autodiscover) no longer follow
  redirects blindly. New `SafeHttp` client: only http/https on ports 80/443,
  every resolved address (A + AAAA) must be public, the connection is pinned
  to the checked addresses via `CURLOPT_RESOLVE` (no DNS rebinding), at most
  3 redirects with a fresh check per hop, connect/total timeout, 2 MiB body cap.
- Security: the private-address check now covers carrier-grade NAT,
  benchmarking/documentation ranges, multicast, `::`, site-local and IPv4
  addresses embedded in IPv6 (IPv4-mapped, NAT64, 6to4, Teredo) — previously
  only `filter_var` ranges and only the first IPv4 address of a host.
- Removed the unused `get_tcp_info()` (connected by hostname, unpinned).
- New option `trusted_ips` (tests only) and `resolver` (custom DNS lookup).

## [0.3.1] - 2026-07-07
- Fixed: TCP batch check no longer hangs indefinitely. The `ssl://` wrapper
  does not support `STREAM_CLIENT_ASYNC_CONNECT` and silently fell back to a
  synchronous connect + TLS handshake without timeout (20s+ per check against
  firewalled hosts, hanging PHP-FPM workers). Connects now always use `tcp://`
  with TLS negotiated afterwards via non-blocking `stream_socket_enable_crypto()`.
- Fixed: SSL candidates (IMAPS 993, SMTPS 465) were never detected because the
  broken `ssl://` async connect always failed with `EINPROGRESS`.
- Banner read is now non-blocking with a hard per-socket deadline (previously a
  blocking `fread()` that could stall the whole batch).
- SNI/certificate verification now uses the original hostname (`peer_name`)
  even though the connect goes to the resolved IP.

## [0.2.0] - 2025-01-23
- Optimized detection speed
- Improved autodetect algorithm

## [0.1.0] - Initial Release
- Multi-strategy mail server detection
- Support for Mozilla ISPDB, Microsoft Autodiscover, DNS SRV
- PSR-3 logging support
