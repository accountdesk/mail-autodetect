# Security Policy

## Supported Versions

Only the latest release receives security fixes.

## In scope

- Bypasses of the SSRF guard with default options: reaching loopback, private, link-local or
  cloud metadata addresses through `SafeHttp` or the TCP probes, DNS rebinding, redirect handling.
- Certificate verification being skipped with default options.
- Denial of service: input, DNS records or responses that make one `autoDetect()` call use far
  more time, memory or connections than the documented limits.
- Results that violate what the README promises about returned candidates (for example an IP
  address or `localhost` as `host`).

## Out of scope

- Wrong or attacker-chosen *public* mail servers in the result. The owner of a domain decides
  which servers the domain uses; show the result to the user before using it with credentials.
- Where a returned host name resolves to. Check the address right before you connect
  (see "What the library checks in its results" in the README).
- Setups with `allow_private_ips`, `trusted_ips`, `verify_ssl => false`, `allow_plain`,
  `allow_insecure_http` or a custom `resolver`.

## Reporting a Vulnerability

Please report privately, not in a public issue: security@accountdesk.de

We acknowledge reports within 5 working days.
