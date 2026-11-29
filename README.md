# Mail-AutoDetect

[![Latest Version](https://img.shields.io/packagist/v/accountdesk/mail-autodetect)](https://packagist.org/packages/accountdesk/mail-autodetect)
[![Total Downloads](https://img.shields.io/packagist/dt/accountdesk/mail-autodetect)](https://packagist.org/packages/accountdesk/mail-autodetect)
[![License](https://img.shields.io/packagist/l/accountdesk/mail-autodetect)](https://packagist.org/packages/accountdesk/mail-autodetect)
[![PHP Version](https://img.shields.io/packagist/php-v/accountdesk/mail-autodetect)](https://packagist.org/packages/accountdesk/mail-autodetect)
[![CI](https://github.com/accountdesk/mail-autodetect/actions/workflows/ci.yml/badge.svg)](https://github.com/accountdesk/mail-autodetect/actions/workflows/ci.yml)

> *Mail server discovery on autopilot*

PHP library for automatic detection of IMAP and SMTP server settings for any domain.

## Installation

### Option 1: Composer

```bash
composer require accountdesk/mail-autodetect
```

### Option 2: Manual

Copy `src/AutoDetector.php` and `src/SafeHttp.php` into your project and include them:

```php
require_once 'path/to/SafeHttp.php';
require_once 'path/to/AutoDetector.php';
```

**Requirements:**
- PHP >= 8.1
- ext-curl, ext-simplexml, ext-openssl
- ext-intl (optional, for internationalized domain names)

## Usage

```php
use MailAutodetect\AutoDetector;

$detector = new AutoDetector();

// With email address (recommended - enables Microsoft Autodiscover)
$result = $detector->autoDetect('user@example.com');

// With domain only (without Autodiscover)
$result = $detector->autoDetect('gmail.com');

print_r($result);
```

**Output:**

```php
[
    'imap' => [
        [
            'host' => 'imap.gmail.com',
            'port' => 993,
            'ssl' => 'ssl',
            'auth' => 'OAuth2',
            'source' => 'mozilla_ispdb',
            'score' => 95,
            'sources' => ['mozilla_ispdb'],
            'match_count' => 1,
        ],
        // more candidates...
    ],
    'smtp' => [
        [
            'host' => 'smtp.gmail.com',
            'port' => 465,
            'ssl' => 'ssl',
            'auth' => 'OAuth2',
            'source' => 'mozilla_ispdb',
            'score' => 95,
            'sources' => ['mozilla_ispdb'],
            'match_count' => 1,
        ],
        // more candidates...
    ],
]
```

## Configuration

```php
$detector = new AutoDetector([
    'timeout_http'  => 10,  // per HTTP request (default: 10s)
    'timeout_tcp'   => 3,   // per batch of TCP probes (default: 3s)
    'timeout_total' => 30,  // time budget for one autoDetect() call (default: 30s)
    'logger'        => $logger,  // PSR-3 logger (optional)
]);

// Threshold: stop early when one strategy finds IMAP+SMTP with score >= threshold
$result = $detector->autoDetect('example.com', threshold: 90);
```

`autoDetect()` accepts an email address or a domain. The domain has to be a host name with at
least one dot; anything else (IP addresses, single labels like `localhost`, special characters,
non-strings) returns an empty result. Internationalized domains need ext-intl.

`timeout_total` is checked before every lookup, request and probe. A DNS lookup that is already
running cannot be interrupted, so a call can overrun the budget by the duration of one lookup.

Options that weaken a check — leave them off unless you know why you need them:

| Option | Default | Effect |
|--------|---------|--------|
| `allow_plain` | `false` | Also return candidates without transport encryption (`ssl => 'plain'`, incl. SMTP on port 25). Their score is capped at 30. |
| `allow_insecure_http` | `false` | Also fetch `http://autoconfig.domain/...`. Anyone on the network path can forge that answer; source `domain_autoconfig_http`, score 60. |
| `verify_ssl` | `true` | `false` switches certificate verification off for HTTPS and TLS probes. Testing only. |
| `allow_private_ips` | `false` | `true` switches the SSRF address check off. Intranet setups only. |
| `trusted_ips` | `[]` | Non-public addresses that pass the address check anyway. Tests only. |
| `resolver` | – | Callable that replaces the DNS lookup of the HTTP client. Tests only. |

### Logging (PSR-3)

```php
use Monolog\Logger;
use Monolog\Handler\StreamHandler;

$logger = new Logger('mail-autodetect');
$logger->pushHandler(new StreamHandler('php://stderr', Logger::DEBUG));

$detector = new AutoDetector(['logger' => $logger]);
```

Log levels:
- `info`: Start/end of detection, threshold reached
- `debug`: Individual strategies, DNS/HTTP requests and their errors, cache hits, dropped candidates
- `warning`: Refused targets (SSRF guard), refused redirects, oversized or DTD-carrying responses,
  rejected input, time budget used up

The email address is never logged, only the domain. Control characters are removed from logged values.

### Caching

DNS and HTTP results are cached in memory for the duration of one `autoDetect()` call, so the
strategies don't repeat each other's lookups. The cache is emptied at the start of every call.

## Detection Strategies

The library uses multiple strategies in descending reliability:

| # | Strategy | Score | Description |
|---|----------|-------|-------------|
| 1 | Mozilla ISPDB | 95 | Thunderbird autoconfig database |
| 2 | Known MX | 92 | Known providers (Gmail, Outlook, etc.) via MX pattern |
| 3 | Microsoft Autodiscover | 92 | Exchange/Office 365 (requires email) |
| 4 | DNS SRV | 90 | RFC 6186 service records |
| 5 | Domain Autoconfig | 90 | `https://autoconfig.domain/mail/config-v1.1.xml` |
| 6 | MX Heuristic | 75-80 | MX record + SPF parsing + TCP check |
| 7 | Standard Hosts | 55-70 | `imap.domain`, `smtp.domain` + TCP check |

**Score calculation:**
- Servers found by multiple *different* sources get +5 bonus per additional source
- Reverse DNS mismatch on guessed hosts: -15 points
- Maximum: 100 points

## Response Format

Each candidate contains:

| Field | Type | Description |
|-------|------|-------------|
| `host` | string | Server hostname |
| `port` | int | Port (993, 465, 587, ...) |
| `ssl` | string | `ssl` or `starttls` (`plain` only with `allow_plain`) |
| `auth` | string\|null | Auth method (if known) |
| `source` | string | Primary source |
| `sources` | array | All sources that found this server |
| `score` | int | Confidence score (0-100) |
| `match_count` | int | Number of sources |

## Security Considerations

> **Important:** This library detects mail server configurations but does NOT validate them.

Before using detected settings with real credentials:

1. **Always confirm with the user** - Show the detected hostname/port and ask for explicit confirmation
2. **Don't auto-connect** - Never automatically test connections with real passwords
3. **Validate the domain** - Ensure the detected hosts belong to the expected domain

Example secure implementation:

```php
$result = $detector->autoDetect($email);
$imap = $result['imap'][0] ?? null;

if ($imap) {
    // Show user the detected settings and ask for confirmation
    echo "Detected IMAP server: {$imap['host']}:{$imap['port']}\n";
    echo "Is this correct? (y/n): ";

    if (readline() !== 'y') {
        // Let user enter settings manually
    }
}
```

**Why this matters:** A malicious domain could configure autoconfig/autodiscover to point to an attacker-controlled server, potentially capturing credentials.

### What the library checks in its results

Hosts and ports come from XML and DNS that the owner of the looked-up domain controls. Before a
candidate is returned:

- `host` must be a host name (ASCII letters, digits, hyphens, at least one dot). IP addresses,
  `localhost` and anything with other characters are dropped.
- `port` must be 1–65535, `ssl` a known value, `auth` a short plain token (otherwise `null`).
- Candidates without transport encryption are dropped unless `allow_plain` is set.

What it does **not** check: where a returned host name points. A name can resolve to an internal
address of your network at the moment your application connects. If the server that performs the
IMAP/SMTP login can reach internal systems, resolve the host yourself right before connecting,
refuse non-public addresses (`MailAutodetect\SafeHttp::isBlockedIp($ip)`) and connect to the
address you checked.

`starttls` means "this port usually offers STARTTLS". The probe does not negotiate it — your mail
client has to require it.

### Where data goes

- The **domain** is sent to Mozilla's ISPDB (`autoconfig.thunderbird.net`) and to your DNS resolver.
- With an email address, the **full address** is posted to `autodiscover.<domain>`, `<domain>` and
  the host named by the domain's `_autodiscover._tcp` SRV record (Microsoft Autodiscover). Pass only
  the domain if you don't want that.
- A request body is never forwarded to another host by a redirect.

### Limits

Work that depends on the looked-up domain is bounded: one time budget per call (`timeout_total`),
at most 3 MX hosts, 10 DNS lookups and 5 hosts from SPF, 32 TCP probes per batch, 256 KiB per HTTP
response, 20 servers per XML document. XML with a DTD is refused.

### SSRF protection

The domain is chosen by whoever types the email address, so every outgoing request is guarded
(`MailAutodetect\SafeHttp`, also usable on its own):

- only `http`/`https`, only ports 80 and 443, no credentials in the URL
- the host must be a plain ASCII host name or an IP literal — no percent-encoding, no IDN
  characters, no numeric forms like `2130706433`; the request URL is rebuilt from the checked parts,
  so the guard and curl cannot disagree about the host
- the host is resolved (A + AAAA) and **every** address must be public — loopback, RFC 1918,
  carrier-grade NAT, link-local incl. cloud metadata (`169.254.169.254`), multicast, reserved,
  `::1`, `fc00::/7`, `fe80::/10` and IPv4 addresses embedded in IPv6 (`::ffff:`, NAT64, 6to4) are refused
- the connection is pinned to the checked addresses (`CURLOPT_RESOLVE`), so a second DNS answer
  cannot redirect it (DNS rebinding)
- after connecting, the peer address is compared with the checked addresses
- redirects are followed manually, at most 3, and each target is checked again; `https` never
  redirects to `http`, and a POST body is not sent to another origin
- connect timeout, total timeout and a cap on the response size (2 MiB)

TCP probes of the candidate servers only accept host names, check the resolved address the same
way and connect to exactly that address. They use the first IPv4 address of a host; hosts that are
reachable over IPv6 only are not probed.

DNS lookups themselves are not restricted.

`allow_private_ips => true` switches the address check off (intranet setups only).

## License

MIT

## Testing

Static analysis (Mago) plus a self-contained check of the SSRF guard (starts a PHP built-in server for the redirect cases):

```bash
php tests/safe_http_test.php
```
