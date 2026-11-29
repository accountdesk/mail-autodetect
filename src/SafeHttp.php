<?php

/**
 * This file is part of accountdesk/mail-autodetect.
 *
 * @license MIT
 * @copyright 2026 accountdesk
 * @see https://github.com/accountdesk/mail-autodetect
 */

declare(strict_types=1);

namespace MailAutodetect;

/**
 * Minimal HTTP client that refuses to talk to internal networks (SSRF guard).
 *
 * For every hop (the initial URL and each redirect target):
 * - only http/https, only the allowed ports (default 80/443), no userinfo
 * - the host must be a plain ASCII host name or an IP literal; the URL handed
 *   to curl is rebuilt from the checked parts, so curl and the guard always
 *   agree on the host name (no percent-encoding, IDN mapping or trailing dot)
 * - the host is resolved (A + AAAA) and EVERY address must be public
 * - the connection is pinned to the checked addresses via CURLOPT_RESOLVE,
 *   so curl never resolves the name a second time (no DNS rebinding)
 * - after connecting, the peer address is compared with the checked addresses
 * - redirects are followed manually (at most `max_redirects`); https never
 *   falls back to http and a request body is never sent to another origin
 *
 * The response body is capped (`max_bytes`) and every request has a connect
 * and a total timeout.
 */
final class SafeHttp
{
  /** @var array{timeout: int, connect_timeout: int, max_redirects: int, max_bytes: int} */
  private array $limits = [
    'timeout' => 10,
    'connect_timeout' => 5,
    'max_redirects' => 3,
    'max_bytes' => 2_097_152,
  ];

  private bool $verify_ssl = true;
  private bool $allow_private_ips = false;
  private string $user_agent = 'Mozilla/5.0 (compatible; mail-autodetect)';

  /** @var list<int> */
  private array $allowed_ports = [80, 443];

  /** @var list<string> */
  private array $trusted_ips = [];

  /** Replaces the DNS lookup: fn(string $host): list<string> */
  private ?\Closure $resolver = null;

  /** @var object|null PSR-3 logger */
  private ?object $logger = null;

  /** Absolute point in time (microtime) after which no request is started */
  private ?float $deadline = null;

  /**
   * Options:
   * - timeout (int, seconds, total per hop), connect_timeout (int, seconds)
   * - verify_ssl (bool)
   * - allow_private_ips (bool) — disables the address check (tests/intranet only)
   * - max_redirects (int, default 3)
   * - max_bytes (int, response body cap, default 2 MiB)
   * - allowed_ports (list<int>, default [80, 443])
   * - trusted_ips (list<string>) — addresses that pass the check although
   *   they are not public (e.g. a local test server); use with care
   * - resolver (callable(string $host): list<string>) — replaces DNS lookup
   * - user_agent (string), logger (PSR-3 object)
   *
   * @param array<string, mixed> $options
   */
  public function __construct(array $options = [])
  {
    foreach (['timeout' => 1, 'connect_timeout' => 1, 'max_redirects' => 0, 'max_bytes' => 1] as $key => $min) {
      $value = $options[$key] ?? null;
      if (is_int($value) || is_numeric($value)) {
        $this->limits[$key] = max($min, (int) $value);
      }
    }
    $verify_ssl = $options['verify_ssl'] ?? null;
    if ($verify_ssl !== null) {
      $this->verify_ssl = (bool) $verify_ssl;
    }
    $allow_private_ips = $options['allow_private_ips'] ?? null;
    if ($allow_private_ips !== null) {
      $this->allow_private_ips = (bool) $allow_private_ips;
    }
    $allowed_ports = $options['allowed_ports'] ?? null;
    if (is_array($allowed_ports)) {
      $this->allowed_ports = array_values(array_map(intval(...), $allowed_ports));
    }
    $trusted_ips = $options['trusted_ips'] ?? null;
    if (is_array($trusted_ips)) {
      $this->trusted_ips = array_values(array_map(strval(...), $trusted_ips));
    }
    $resolver = $options['resolver'] ?? null;
    if (is_callable($resolver)) {
      $this->resolver = \Closure::fromCallable($resolver);
    }
    $user_agent = $options['user_agent'] ?? null;
    if (is_string($user_agent)) {
      $this->user_agent = $user_agent;
    }
    $logger = $options['logger'] ?? null;
    if (is_object($logger)) {
      $this->logger = $logger;
    }
  }

  /**
   * True if the address is not a public unicast address (or not an IP at all).
   */
  public static function isBlockedIp(string $ip): bool
  {
    $bin = self::packIp($ip);
    if ($bin === null) {
      return true;
    }

    if (strlen($bin) === 16) {
      $prefix12 = substr($bin, 0, 12);
      $embedded = null;
      if ($prefix12 === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff") {
        $embedded = substr($bin, 12); // IPv4-mapped ::ffff:a.b.c.d
      } elseif ($prefix12 === "\x00\x64\xff\x9b\x00\x00\x00\x00\x00\x00\x00\x00") {
        $embedded = substr($bin, 12); // NAT64 64:ff9b::/96
      } elseif (substr($bin, 0, 2) === "\x20\x02") {
        $embedded = substr($bin, 2, 4); // 6to4 2002::/16
      } elseif (
        $prefix12 === str_repeat("\x00", 12)
        && substr($bin, 12) !== "\x00\x00\x00\x00"
        && substr($bin, 12) !== "\x00\x00\x00\x01"
      ) {
        $embedded = substr($bin, 12); // IPv4-compatible ::a.b.c.d (deprecated)
      }
      if ($embedded !== null) {
        $bin = $embedded;
      } elseif ((ord($bin[0]) & 0xe0) !== 0x20) {
        return true; // only global unicast (2000::/3) can be public
      }
    }

    foreach (self::blockedCidrs() as $cidr) {
      if (self::inCidr($bin, $cidr)) {
        return true;
      }
    }

    return false;
  }

  /**
   * True if the address is in the list. Compares the binary form, so
   * different spellings of the same address match.
   *
   * @param list<string> $list
   */
  public static function ipInList(string $ip, array $list): bool
  {
    $bin = self::packIp($ip);
    if ($bin === null) {
      return false;
    }
    foreach ($list as $entry) {
      if (self::packIp($entry) === $bin) {
        return true;
      }
    }

    return false;
  }

  /**
   * No request is started after this point in time, and a running request is
   * cut off there (null = no limit). DNS lookups cannot be interrupted.
   */
  public function setDeadline(?float $deadline): void
  {
    $this->deadline = $deadline;
  }

  /**
   * Checks a URL without fetching it.
   *
   * @return array{scheme: string, host: string, port: int, ips: list<string>, url: string}|string
   *   the checked target (`url` is the normalized URL that is fetched),
   *   or a short reason why it was rejected
   */
  public function check(string $url): array|string
  {
    // No control characters, whitespace, backslashes or non-ASCII bytes:
    // parsers disagree on all of them.
    if (preg_match('/[\x00-\x20\x7f-\xff\\\\]/', $url) === 1) {
      return 'invalid url';
    }
    $parts = parse_url($url);
    if ($parts === false) {
      return 'invalid url';
    }
    $scheme = strtolower($parts['scheme'] ?? '');
    $raw_host = $parts['host'] ?? '';
    if ($scheme === '' || $raw_host === '') {
      return 'invalid url';
    }
    if ($scheme !== 'http' && $scheme !== 'https') {
      return 'scheme not allowed';
    }
    if (($parts['user'] ?? null) !== null || ($parts['pass'] ?? null) !== null) {
      return 'credentials in url not allowed';
    }
    $default_port = $scheme === 'https' ? 443 : 80;
    $port = (int) ($parts['port'] ?? $default_port);
    if (!in_array($port, $this->allowed_ports, true)) {
      return 'port not allowed';
    }

    if (str_starts_with($raw_host, '[')) {
      // IPv6 literal: exactly "[address]", no zone id
      $literal = strtolower(substr($raw_host, 1, -1));
      if (!str_ends_with($raw_host, ']') || filter_var($literal, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false) {
        return 'invalid host';
      }
      $host = '[' . $literal . ']';
      $ips = [$literal];
    } elseif (filter_var($raw_host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
      $host = $raw_host;
      $ips = [$raw_host];
    } else {
      $host = strtolower(str_ends_with($raw_host, '.') ? substr($raw_host, 0, -1) : $raw_host);
      if (!self::isHostName($host)) {
        return 'invalid host';
      }
      $ips = $this->resolve($host);
    }
    if ($ips === []) {
      return 'host not resolvable';
    }

    if (!$this->allow_private_ips) {
      foreach ($ips as $ip) {
        if (self::isBlockedIp($ip) && !self::ipInList($ip, $this->trusted_ips)) {
          return 'address not allowed (' . $ip . ')';
        }
      }
    }

    // curl gets this URL, never the original string: the host is exactly the
    // name that was checked and pinned.
    $query = $parts['query'] ?? null;
    $normalized = $scheme . '://' . $host . ':' . (string) $port . ($parts['path'] ?? '/');
    if ($query !== null) {
      $normalized .= '?' . $query;
    }

    return ['scheme' => $scheme, 'host' => $host, 'port' => $port, 'ips' => $ips, 'url' => $normalized];
  }

  /**
   * GET request. Returns the body, or false on error/blocked target/HTTP >= 400.
   */
  public function get(string $url): string|false
  {
    return $this->request('GET', $url, null, []);
  }

  /**
   * POST request. Returns the body, or false on error/blocked target/HTTP >= 400.
   */
  public function post(
    string $url,
    string $body,
    string $content_type = 'application/x-www-form-urlencoded',
  ): string|false {
    return $this->request('POST', $url, $body, ['Content-Type: ' . $content_type]);
  }

  /**
   * @param list<string> $headers
   */
  private function request(string $method, string $url, ?string $body, array $headers): string|false
  {
    $previous = null;

    for ($hop = 0; $hop <= $this->limits['max_redirects']; $hop++) {
      if ($this->deadline !== null && microtime(true) >= $this->deadline) {
        $this->log('warning', 'HTTP request skipped, deadline reached', ['url' => $url, 'hop' => $hop]);
        return false;
      }

      $target = $this->check($url);
      if (is_string($target)) {
        $level = $target === 'host not resolvable' ? 'debug' : 'warning';
        $this->log($level, 'Blocked HTTP request', ['url' => $url, 'reason' => $target, 'hop' => $hop]);
        return false;
      }

      if ($previous !== null) {
        if ($previous['scheme'] === 'https' && $target['scheme'] !== 'https') {
          $this->log('warning', 'Blocked redirect from https to http', ['url' => $url, 'hop' => $hop]);
          return false;
        }
        $same_origin =
          $previous['scheme'] === $target['scheme']
          && $previous['host'] === $target['host']
          && $previous['port'] === $target['port'];
        if ($body !== null && !$same_origin) {
          $this->log('warning', 'Blocked redirect that would send the request body to another origin', [
            'url' => $url,
            'hop' => $hop,
          ]);
          return false;
        }
      }

      $result = $this->exec($method, $body, $headers, $target);
      if ($result === null) {
        return false;
      }

      [$code, $response, $location] = $result;
      if ($code >= 300 && $code < 400) {
        if ($location === '' || !in_array($code, [301, 302, 303, 307, 308], true)) {
          $this->log('debug', 'HTTP redirect without usable target', ['url' => $url, 'code' => $code]);
          return false;
        }
        $this->log('debug', 'HTTP redirect', ['from' => $url, 'to' => $location, 'code' => $code]);
        $previous = $target;
        $url = $location;
        // Same semantics as curl's FOLLOWLOCATION: 307/308 keep the method,
        // everything else continues as GET without body.
        if ($code !== 307 && $code !== 308) {
          $method = 'GET';
          $body = null;
          $headers = [];
        }
        continue;
      }

      if ($code >= 400 || $code === 0) {
        $this->log('debug', 'HTTP error', ['url' => $url, 'code' => $code]);
        return false;
      }

      return $response;
    }

    $this->log('warning', 'Too many redirects', ['url' => $url, 'max' => $this->limits['max_redirects']]);
    return false;
  }

  /**
   * One request without following redirects.
   *
   * @param list<string> $headers
   * @param array{scheme: string, host: string, port: int, ips: list<string>, url: string} $target
   * @return array{0: int, 1: string, 2: string}|null [status, body, absolute redirect target]
   */
  private function exec(string $method, ?string $body, array $headers, array $target): ?array
  {
    $url = $target['url'];
    $timeout_ms = $this->limits['timeout'] * 1000;
    $connect_timeout_ms = $this->limits['connect_timeout'] * 1000;
    if ($this->deadline !== null) {
      $remaining_ms = (int) (($this->deadline - microtime(true)) * 1000);
      if ($remaining_ms <= 0) {
        return null;
      }
      $timeout_ms = min($timeout_ms, $remaining_ms);
      $connect_timeout_ms = min($connect_timeout_ms, $remaining_ms);
    }

    $ch = curl_init();
    if ($ch === false) {
      $this->log('warning', 'curl_init failed');
      return null;
    }

    $resolve = [];
    if (self::packIp($target['host']) === null) {
      $addresses = array_map(static fn(string $ip): string => str_contains($ip, ':')
        ? '[' . $ip . ']'
        : $ip, $target['ips']);
      $resolve[] = $target['host'] . ':' . $target['port'] . ':' . implode(',', $addresses);
    }

    $response = '';
    $too_big = false;
    $max_bytes = $this->limits['max_bytes'];

    $options = [
      CURLOPT_URL => $url,
      CURLOPT_RETURNTRANSFER => false,
      CURLOPT_FOLLOWLOCATION => false,
      CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
      CURLOPT_RESOLVE => $resolve,
      CURLOPT_CONNECTTIMEOUT_MS => $connect_timeout_ms,
      CURLOPT_TIMEOUT_MS => $timeout_ms,
      CURLOPT_SSL_VERIFYPEER => $this->verify_ssl,
      CURLOPT_SSL_VERIFYHOST => $this->verify_ssl ? 2 : 0,
      CURLOPT_USERAGENT => $this->user_agent,
      CURLOPT_NOPROXY => '*',
      CURLOPT_WRITEFUNCTION => static function ($_ch, string $chunk) use (&$response, &$too_big, $max_bytes): int {
        if ((strlen($response) + strlen($chunk)) > $max_bytes) {
          $too_big = true;
          return 0;
        }
        $response .= $chunk;
        return strlen($chunk);
      },
    ];
    if ($method === 'POST') {
      $options[CURLOPT_POST] = true;
      $options[CURLOPT_POSTFIELDS] = (string) $body;
    }
    if ($headers !== []) {
      $options[CURLOPT_HTTPHEADER] = $headers;
    }
    // Defence in depth: whatever curl made of the URL, it must have connected
    // to one of the checked addresses. PHP >= 8.4 aborts before the request
    // is sent, older versions discard the response.
    $checked_ips = $target['ips'];
    $prereq_option = self::curlConstant('CURLOPT_PREREQFUNCTION');
    $prereq_ok = self::curlConstant('CURL_PREREQFUNC_OK');
    $prereq_abort = self::curlConstant('CURL_PREREQFUNC_ABORT');
    if ($prereq_option !== null && $prereq_ok !== null && $prereq_abort !== null) {
      $options[$prereq_option] = static fn(mixed $_ch, string $peer_ip): int => self::ipInList($peer_ip, $checked_ips)
        ? $prereq_ok
        : $prereq_abort;
    }
    curl_setopt_array($ch, $options);

    $ok = curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $location = (string) curl_getinfo($ch, CURLINFO_REDIRECT_URL);
    $peer_ip = (string) curl_getinfo($ch, CURLINFO_PRIMARY_IP);

    if ($ok !== false && !self::ipInList($peer_ip, $checked_ips)) {
      $this->log('warning', 'HTTP peer is not one of the checked addresses', ['url' => $url, 'peer' => $peer_ip]);
      return null;
    }

    if ($too_big) {
      $this->log('warning', 'HTTP response too large', ['url' => $url, 'max_bytes' => $max_bytes]);
      return null;
    }
    if ($ok === false) {
      $this->log('debug', 'HTTP request failed', ['url' => $url, 'error' => curl_error($ch)]);
      return null;
    }

    return [$code, $response, $location];
  }

  private function pastDeadline(): bool
  {
    return $this->deadline !== null && microtime(true) >= $this->deadline;
  }

  /**
   * @return list<string>
   */
  private function resolve(string $host): array
  {
    if ($this->resolver !== null) {
      $ips = ($this->resolver)($host);
      if (!is_array($ips)) {
        return [];
      }
      return array_values(array_unique(array_filter($ips, is_string(...))));
    }

    $ips = [];
    $records_a = @dns_get_record($host, DNS_A);
    if (is_array($records_a)) {
      foreach ($records_a as $record) {
        $ip = (string) ($record['ip'] ?? '');
        if ($ip !== '') {
          $ips[] = $ip;
        }
      }
    }
    $records_aaaa = $this->pastDeadline() ? false : @dns_get_record($host, DNS_AAAA);
    if (is_array($records_aaaa)) {
      foreach ($records_aaaa as $record) {
        $ip = (string) ($record['ipv6'] ?? '');
        if ($ip !== '') {
          $ips[] = $ip;
        }
      }
    }
    if ($ips === [] && !$this->pastDeadline()) {
      // dns_get_record ignores /etc/hosts; fall back to the system resolver.
      $list = @gethostbynamel($host);
      if (is_array($list)) {
        $ips = $list;
      }
    }

    return array_values(array_unique($ips));
  }

  /**
   * Non-public address ranges (IPv4 and IPv6) in CIDR notation.
   * IPv6 transition forms that embed an IPv4 address (IPv4-mapped,
   * IPv4-compatible, NAT64, 6to4) are unwrapped and checked as IPv4.
   * IPv6 outside 2000::/3 is refused before this list is consulted.
   *
   * @return list<string>
   */
  private static function blockedCidrs(): array
  {
    return [
      '0.0.0.0/8', // "this network"
      '10.0.0.0/8', // RFC 1918
      '100.64.0.0/10', // carrier-grade NAT
      '127.0.0.0/8', // loopback
      '169.254.0.0/16', // link-local incl. cloud metadata (169.254.169.254)
      '172.16.0.0/12', // RFC 1918
      '192.0.0.0/24', // IETF protocol assignments
      '192.0.2.0/24', // TEST-NET-1
      '192.88.99.0/24', // 6to4 relay anycast
      '192.168.0.0/16', // RFC 1918
      '198.18.0.0/15', // benchmarking
      '198.51.100.0/24', // TEST-NET-2
      '203.0.113.0/24', // TEST-NET-3
      '224.0.0.0/4', // multicast
      '240.0.0.0/4', // reserved + broadcast
      '::/128', // unspecified
      '::1/128', // loopback
      '100::/64', // discard-only
      '168.63.129.16/32', // Azure platform address (metadata, health probes)
      '2001::/23', // IETF protocol assignments incl. Teredo, ORCHID, benchmarking
      '2001:db8::/32', // documentation
      '3fff::/20', // documentation (RFC 9637)
      'fc00::/7', // unique local
      'fe80::/10', // link-local
      'fec0::/10', // site-local (deprecated)
      'ff00::/8', // multicast
    ];
  }

  /**
   * Plain ASCII host name: letters, digits, hyphen and underscore, at most
   * 253 bytes. The last label must not look like a number, otherwise curl
   * and inet_aton() would read the name as an IPv4 address.
   */
  private static function isHostName(string $host): bool
  {
    if ($host === '' || strlen($host) > 253) {
      return false;
    }
    $label = '[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?';
    if (preg_match('/^' . $label . '(?:\\.' . $label . ')*$/D', $host) !== 1) {
      return false;
    }
    $dot = strrpos($host, '.');
    $last = $dot === false ? $host : substr($host, $dot + 1);

    return preg_match('/^(?:[0-9]+|0x[0-9a-f]*)$/D', $last) !== 1;
  }

  /**
   * Value of a curl constant that only newer PHP versions define.
   */
  private static function curlConstant(string $name): ?int
  {
    if (!defined($name)) {
      return null;
    }
    try {
      $value = constant($name);
    } catch (\Error) {
      return null;
    }

    return is_int($value) ? $value : null;
  }

  /**
   * Binary form of an IP address (4 or 16 bytes), null if it is not one.
   * Square brackets around the address are accepted.
   */
  private static function packIp(string $ip): ?string
  {
    if (str_starts_with($ip, '[') && str_ends_with($ip, ']')) {
      $ip = substr($ip, 1, -1);
    }
    if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
      return null;
    }
    $bin = @inet_pton($ip);

    return $bin === false ? null : $bin;
  }

  private static function inCidr(string $bin, string $cidr): bool
  {
    [$net, $bits] = explode('/', $cidr, 2);
    $net_bin = inet_pton($net);
    if ($net_bin === false || strlen($net_bin) !== strlen($bin)) {
      return false;
    }
    $bits = (int) $bits;
    $bytes = $bits >> 3;
    if (substr($bin, 0, $bytes) !== substr($net_bin, 0, $bytes)) {
      return false;
    }
    $rest = $bits % 8;
    if ($rest === 0) {
      return true;
    }
    $mask = (0xff << (8 - $rest)) & 0xff;
    return (ord($bin[$bytes]) & $mask) === (ord($net_bin[$bytes]) & $mask);
  }

  /**
   * @param array<string, mixed> $context
   */
  private function log(string $level, string $message, array $context = []): void
  {
    if ($this->logger === null) {
      return;
    }
    $this->logger->$level($message, $context);
  }
}
