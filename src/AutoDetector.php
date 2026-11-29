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

class AutoDetector
{
  /** Upper bounds for work that is driven by DNS/XML content of the looked-up domain */
  private const MAX_MX_HOSTS = 3;
  private const MAX_SPF_HOSTS = 5;
  private const MAX_SPF_LOOKUPS = 10;
  private const MAX_TCP_CHECKS = 32;
  private const MAX_XML_SERVERS = 20;
  private const MAX_HTTP_BYTES = 262_144;

  /** Score cap for candidates without transport encryption / from plain http */
  private const SCORE_PLAIN = 30;
  private const SCORE_INSECURE_HTTP = 60;

  private int $timeout_http = 10;
  private int $timeout_tcp = 3;

  /** @var int Time budget for one autoDetect() call in seconds */
  private int $timeout_total = 30;

  /** @var bool Verify SSL certificates (disable only for testing!) */
  private bool $verify_ssl = true;

  /** @var bool Allow connections to private/internal IP ranges */
  private bool $allow_private_ips = false;

  /** @var bool Return candidates without transport encryption (score capped) */
  private bool $allow_plain = false;

  /** @var bool Also try autoconfig over plain http (score capped) */
  private bool $allow_insecure_http = false;

  /** @var list<string> Non-public addresses that are allowed anyway (tests only) */
  private array $trusted_ips = [];

  /** @var object|null PSR-3 Logger */
  private ?object $logger = null;

  /** @var array<string, mixed> In-memory cache, reset at the start of every autoDetect() call */
  private array $cache = [];

  /** End of the time budget of the running autoDetect() call (microtime) */
  private float $deadline = PHP_FLOAT_MAX;

  /** DNS lookups spent on SPF records in the running call */
  private int $spf_lookups = 0;

  /** HTTP client with SSRF guard (public addresses only, pinned, max 3 redirects) */
  private SafeHttp $http;

  /**
   * Options:
   * - timeout_http (int, seconds per HTTP request), timeout_tcp (int, seconds per TCP probe batch)
   * - timeout_total (int, seconds, budget for one autoDetect() call, default 30)
   * - allow_plain (bool) — also return candidates without TLS (score capped at 30)
   * - allow_insecure_http (bool) — also try autoconfig over plain http (score capped at 60)
   * - logger (PSR-3 object)
   * - verify_ssl (bool), allow_private_ips (bool), trusted_ips (list<string>),
   *   resolver (callable) — weaken the checks, tests/intranet only
   *
   * @param array<string, mixed> $options
   */
  public function __construct(array $options = [])
  {
    if (isset($options['timeout_http'])) {
      $this->timeout_http = max(1, (int) $options['timeout_http']);
    }
    if (isset($options['timeout_tcp'])) {
      $this->timeout_tcp = max(1, (int) $options['timeout_tcp']);
    }
    if (isset($options['timeout_total'])) {
      $this->timeout_total = max(1, (int) $options['timeout_total']);
    }
    if (isset($options['verify_ssl'])) {
      $this->verify_ssl = (bool) $options['verify_ssl'];
    }
    if (isset($options['allow_private_ips'])) {
      $this->allow_private_ips = (bool) $options['allow_private_ips'];
    }
    if (isset($options['allow_plain'])) {
      $this->allow_plain = (bool) $options['allow_plain'];
    }
    if (isset($options['allow_insecure_http'])) {
      $this->allow_insecure_http = (bool) $options['allow_insecure_http'];
    }
    if (isset($options['logger']) && is_object($options['logger'])) {
      $this->logger = $options['logger'];
    }
    if (isset($options['trusted_ips']) && is_array($options['trusted_ips'])) {
      $this->trusted_ips = array_values(array_map(strval(...), $options['trusted_ips']));
    }

    $this->http = new SafeHttp([
      'timeout' => $this->timeout_http,
      'connect_timeout' => min($this->timeout_http, 5),
      'verify_ssl' => $this->verify_ssl,
      'allow_private_ips' => $this->allow_private_ips,
      'max_redirects' => 3,
      'max_bytes' => self::MAX_HTTP_BYTES,
      'trusted_ips' => $this->trusted_ips,
      'resolver' => $options['resolver'] ?? null,
      'user_agent' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
      'logger' => $this->logger,
    ]);
  }

  /**
   * PSR-3 compatible logging. Control characters are removed from string
   * values: most of them come from DNS, XML or the caller's user.
   */
  private function log(string $level, string $message, array $context = []): void
  {
    if ($this->logger === null) {
      return;
    }
    foreach ($context as $key => $value) {
      if (is_string($value)) {
        $context[$key] = (string) preg_replace('/[\x00-\x1f\x7f]/', '?', $value);
      }
    }
    $this->logger->$level($message, $context);
  }

  /**
   * Main function: collects candidates from all sources
   *
   * Input that is not an email address or a host name with at least one dot
   * (IP addresses, single labels, special characters) yields an empty result.
   *
   * @param mixed $email_or_domain Email address or domain (string)
   * @param int $threshold Score threshold - stop early when IMAP+SMTP with score >= threshold found
   * @return array{imap: list<array<array-key, mixed>>, smtp: list<array<array-key, mixed>>}
   */
  public function autoDetect(mixed $email_or_domain, int $threshold = 90): array
  {
    $input = $this->parse_input($email_or_domain);
    if ($input === null) {
      $this->log('warning', 'AutoDetect rejected the input (not an email address or domain)');
      return ['imap' => [], 'smtp' => []];
    }
    [$email, $domain] = $input;

    // Fresh state per run: the cache only avoids duplicate lookups within one
    // call, and all work has to fit into the time budget.
    $this->cache = [];
    $this->spf_lookups = 0;
    $this->deadline = microtime(true) + $this->timeout_total;
    $this->http->setDeadline($this->deadline);

    $this->log('info', 'AutoDetect started', [
      'domain' => $domain,
      'with_email' => $email !== null,
      'threshold' => $threshold,
    ]);

    $imap = [];
    $smtp = [];

    $getters = [
      'get_from_mozilla_ispdb',
      'get_from_known_mx',
      'get_from_microsoft_autodiscover',
      'get_from_dns_srv',
      'get_from_domain_autoconfig',
      'get_from_mx_heuristic',
      'get_from_standard_hosts',
    ];

    foreach ($getters as $getter) {
      if (microtime(true) >= $this->deadline) {
        $this->log('warning', 'Time budget used up, skipping remaining strategies', ['next' => $getter]);
        break;
      }
      $this->log('debug', "Strategy: {$getter}", ['domain' => $domain]);

      if ($getter === 'get_from_microsoft_autodiscover') {
        if (!$email) {
          continue;
        }
        $result = $this->get_from_microsoft_autodiscover($email);
      } else {
        $result = $this->$getter($domain);
      }
      $result = [
        'imap' => $this->filter_candidates($result['imap']),
        'smtp' => $this->filter_candidates($result['smtp']),
      ];

      $imap_count = count($result['imap']);
      $smtp_count = count($result['smtp']);

      if ($imap_count > 0 || $smtp_count > 0) {
        $this->log('debug', "Found via {$getter}", [
          'imap' => $imap_count,
          'smtp' => $smtp_count,
        ]);
      }

      $imap = array_merge($imap, $result['imap']);
      $smtp = array_merge($smtp, $result['smtp']);

      // Check if good candidate found (both with score > threshold)
      $best_imap = $result['imap'] !== [] ? max(array_column($result['imap'], 'score')) : 0;
      $best_smtp = $result['smtp'] !== [] ? max(array_column($result['smtp'], 'score')) : 0;

      if ($best_imap >= $threshold && $best_smtp >= $threshold) {
        $this->log('info', 'Threshold reached, stopping early', [
          'getter' => $getter,
          'best_imap' => $best_imap,
          'best_smtp' => $best_smtp,
        ]);
        break;
      }
    }

    // Deduplicate (same host+port, highest score wins)
    $imap = $this->deduplicate($imap);
    $smtp = $this->deduplicate($smtp);

    // Sort by score (highest first)
    usort($imap, static fn($a, $b) => $b['score'] <=> $a['score']);
    usort($smtp, static fn($a, $b) => $b['score'] <=> $a['score']);

    $this->deadline = PHP_FLOAT_MAX;
    $this->http->setDeadline(null);

    $this->log('info', 'AutoDetect completed', [
      'domain' => $domain,
      'imap_count' => count($imap),
      'smtp_count' => count($smtp),
    ]);

    return [
      'imap' => $imap,
      'smtp' => $smtp,
    ];
  }

  // ============================================================
  // CANDIDATE GETTERS (each returns array of candidates with score)
  // ============================================================

  /**
   * 1. Mozilla ISPDB - Thunderbird autoconfig database
   * Score: 95 (very reliable for known providers)
   * @return array ['imap' => [...], 'smtp' => [...]]
   */
  private function get_from_mozilla_ispdb($domain)
  {
    $result = ['imap' => [], 'smtp' => []];
    $source = 'mozilla_ispdb';
    $score = 95;

    $url = 'https://autoconfig.thunderbird.net/v1.1/' . rawurlencode((string) $domain);
    $xml = $this->http_get($url);

    if (!$xml) {
      return $result;
    }

    $config = $this->parse_xml($xml);
    if ($config === null) {
      return $result;
    }

    return $this->parse_autoconfig($config, (string) $domain, $source, $score);
  }

  /**
   * 2. Known MX Patterns - Detect known providers by MX record
   * Score: 92 (very reliable, no HTTP needed)
   * @return array ['imap' => [...], 'smtp' => [...]]
   */
  private function get_from_known_mx($domain)
  {
    $source = 'known_mx';

    // Known providers: MX pattern => direct output format
    $known_providers = [
      // Google / Gmail
      'google.com' => [
        'imap' => ['host' => 'imap.gmail.com', 'port' => 993, 'ssl' => 'ssl', 'auth' => 'OAuth2'],
        'smtp' => ['host' => 'smtp.gmail.com', 'port' => 465, 'ssl' => 'ssl', 'auth' => 'OAuth2'],
      ],
      'googlemail.com' => [
        'imap' => ['host' => 'imap.gmail.com', 'port' => 993, 'ssl' => 'ssl', 'auth' => 'OAuth2'],
        'smtp' => ['host' => 'smtp.gmail.com', 'port' => 465, 'ssl' => 'ssl', 'auth' => 'OAuth2'],
      ],
      // Microsoft / Outlook / Office 365
      'outlook.com' => [
        'imap' => ['host' => 'outlook.office365.com', 'port' => 993, 'ssl' => 'ssl', 'auth' => 'OAuth2'],
        'smtp' => ['host' => 'smtp.office365.com', 'port' => 587, 'ssl' => 'starttls', 'auth' => 'OAuth2'],
      ],
      'protection.outlook.com' => [
        'imap' => ['host' => 'outlook.office365.com', 'port' => 993, 'ssl' => 'ssl', 'auth' => 'OAuth2'],
        'smtp' => ['host' => 'smtp.office365.com', 'port' => 587, 'ssl' => 'starttls', 'auth' => 'OAuth2'],
      ],
      // Yahoo
      'yahoodns.net' => [
        'imap' => ['host' => 'imap.mail.yahoo.com', 'port' => 993, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
        'smtp' => ['host' => 'smtp.mail.yahoo.com', 'port' => 465, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
      ],
      // GMX
      'gmx.net' => [
        'imap' => ['host' => 'imap.gmx.net', 'port' => 993, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
        'smtp' => ['host' => 'mail.gmx.net', 'port' => 587, 'ssl' => 'starttls', 'auth' => 'password-cleartext'],
      ],
      // Web.de
      'web.de' => [
        'imap' => ['host' => 'imap.web.de', 'port' => 993, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
        'smtp' => ['host' => 'smtp.web.de', 'port' => 587, 'ssl' => 'starttls', 'auth' => 'password-cleartext'],
      ],
      // IONOS / 1&1
      'ionos.com' => [
        'imap' => ['host' => 'imap.ionos.de', 'port' => 993, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
        'smtp' => ['host' => 'smtp.ionos.de', 'port' => 587, 'ssl' => 'starttls', 'auth' => 'password-cleartext'],
      ],
      'mx00.ionos.de' => [
        'imap' => ['host' => 'imap.ionos.de', 'port' => 993, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
        'smtp' => ['host' => 'smtp.ionos.de', 'port' => 587, 'ssl' => 'starttls', 'auth' => 'password-cleartext'],
      ],
      'mx01.ionos.de' => [
        'imap' => ['host' => 'imap.ionos.de', 'port' => 993, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
        'smtp' => ['host' => 'smtp.ionos.de', 'port' => 587, 'ssl' => 'starttls', 'auth' => 'password-cleartext'],
      ],
      'mx00.udag.de' => [
        'imap' => ['host' => 'imaps.udag.de', 'port' => 993, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
        'smtp' => ['host' => 'smtps.udag.de', 'port' => 465, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
      ],
      'mx01.udag.de' => [
        'imap' => ['host' => 'imaps.udag.de', 'port' => 993, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
        'smtp' => ['host' => 'smtps.udag.de', 'port' => 465, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
      ],
      'perfora.net' => [
        'imap' => ['host' => 'imap.ionos.de', 'port' => 993, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
        'smtp' => ['host' => 'smtp.ionos.de', 'port' => 587, 'ssl' => 'starttls', 'auth' => 'password-cleartext'],
      ],
      // Strato
      'strato.de' => [
        'imap' => ['host' => 'imap.strato.de', 'port' => 993, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
        'smtp' => ['host' => 'smtp.strato.de', 'port' => 465, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
      ],
      'smtpin.rzone.de' => [
        'imap' => ['host' => 'imap.strato.de', 'port' => 993, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
        'smtp' => ['host' => 'smtp.strato.de', 'port' => 465, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
      ],
      // iCloud
      'icloud.com' => [
        'imap' => ['host' => 'imap.mail.me.com', 'port' => 993, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
        'smtp' => ['host' => 'smtp.mail.me.com', 'port' => 587, 'ssl' => 'starttls', 'auth' => 'password-cleartext'],
      ],
      // Zoho
      'zoho.com' => [
        'imap' => ['host' => 'imap.zoho.com', 'port' => 993, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
        'smtp' => ['host' => 'smtp.zoho.com', 'port' => 465, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
      ],
      // Fastmail
      'fastmail.com' => [
        'imap' => ['host' => 'imap.fastmail.com', 'port' => 993, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
        'smtp' => ['host' => 'smtp.fastmail.com', 'port' => 465, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
      ],
      // mailbox.org
      'mailbox.org' => [
        'imap' => ['host' => 'imap.mailbox.org', 'port' => 993, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
        'smtp' => ['host' => 'smtp.mailbox.org', 'port' => 465, 'ssl' => 'ssl', 'auth' => 'password-cleartext'],
      ],
    ];

    // Only the preferred MX hosts count; the name has to be the provider's
    // domain or a subdomain of it ("mx.cobweb.de" is not web.de).
    foreach ($this->get_mx_hosts($domain) as $mx_host) {
      foreach ($known_providers as $pattern => $config) {
        if ($mx_host === $pattern || str_ends_with($mx_host, '.' . $pattern)) {
          $this->log('debug', 'Known MX match', ['mx' => $mx_host, 'pattern' => $pattern]);

          return [
            'imap' => [array_merge($config['imap'], ['source' => $source, 'score' => 92])],
            'smtp' => [array_merge($config['smtp'], ['source' => $source, 'score' => 92])],
          ];
        }
      }
    }

    return ['imap' => [], 'smtp' => []];
  }

  /**
   * 3. Microsoft Autodiscover (Exchange/Office 365)
   * Score: 92 (very reliable for Exchange)
   * @param string $email The email address
   * @return array ['imap' => [...], 'smtp' => [...]]
   */
  private function get_from_microsoft_autodiscover($email)
  {
    $result = ['imap' => [], 'smtp' => []];
    $source = 'microsoft_autodiscover';
    $score = 92;

    $domain = substr($email, (int) strrpos($email, '@') + 1);

    // Try autodiscover URLs
    $urls = [
      "https://autodiscover.{$domain}/autodiscover/autodiscover.xml",
      "https://{$domain}/autodiscover/autodiscover.xml",
    ];

    // DNS SRV record as fallback
    $srv = $this->get_srv_target("_autodiscover._tcp.{$domain}");
    if ($srv !== null) {
      $urls[] = "https://{$srv['host']}/autodiscover/autodiscover.xml";
    }

    // Autodiscover request XML
    $request_xml = '<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006">
  <Request>
    <EMailAddress>' . htmlspecialchars($email) . '</EMailAddress>
    <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>
  </Request>
</Autodiscover>';

    foreach ($urls as $url) {
      $response = $this->http_post($url, $request_xml, 'text/xml');

      if ($response === false || $response === '') {
        continue;
      }

      $config = $this->parse_xml($response);
      if ($config === null) {
        continue;
      }

      // Register namespace for XPath
      $config->registerXPathNamespace(
        'a',
        'http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a',
      );

      // Search for protocol entries
      $protocols = $config->xpath('//a:Protocol');
      if (!is_array($protocols) || $protocols === []) {
        $protocols = $config->xpath('//Protocol');
      }
      if (!is_array($protocols) || $protocols === []) {
        continue;
      }

      foreach (array_slice($protocols, 0, self::MAX_XML_SERVERS) as $protocol) {
        $type = strtoupper((string) ($protocol->Type ?? ''));
        $server = (string) ($protocol->Server ?? '');
        $port = (int) ($protocol->Port ?? 0);
        $ssl = strtolower((string) ($protocol->SSL ?? '')) === 'on';

        if ($server === '' || $port === 0) {
          continue;
        }

        if ($type === 'IMAP') {
          $result['imap'][] = [
            'host' => $server,
            'port' => $port,
            'ssl' => $ssl ? 'ssl' : 'starttls',
            'auth' => null,
            'source' => $source,
            'score' => $score,
          ];
        } elseif ($type === 'SMTP') {
          $result['smtp'][] = [
            'host' => $server,
            'port' => $port,
            'ssl' => $ssl ? 'ssl' : 'starttls',
            'auth' => null,
            'source' => $source,
            'score' => $score,
          ];
        }
      }

      // If found, don't try more URLs
      if ($result['imap'] !== [] || $result['smtp'] !== []) {
        break;
      }
    }

    return $result;
  }

  /**
   * 4. DNS SRV Records (RFC 6186)
   * Score: 90 (official standard, but rarely used)
   * @return array ['imap' => [...], 'smtp' => [...]]
   */
  private function get_from_dns_srv($domain)
  {
    $result = ['imap' => [], 'smtp' => []];
    $source = 'dns_srv';
    $score = 90;

    $records = [
      ['imap', "_imaps._tcp.{$domain}", 'ssl', $score],
      ['imap', "_imap._tcp.{$domain}", 'starttls', $score - 5],
      ['smtp', "_submissions._tcp.{$domain}", 'ssl', $score],
      ['smtp', "_submission._tcp.{$domain}", 'starttls', $score - 5],
    ];

    foreach ($records as [$service, $name, $ssl, $record_score]) {
      $srv = $this->get_srv_target($name);
      if ($srv === null) {
        continue;
      }
      $result[$service][] = [
        'host' => $srv['host'],
        'port' => $srv['port'],
        'ssl' => $ssl,
        'auth' => null,
        'source' => $source,
        'score' => $record_score,
      ];
    }

    return $result;
  }

  /**
   * 5. Autoconfig on the domain itself
   * Score: 90 (configured by domain owner)
   * @return array ['imap' => [...], 'smtp' => [...]]
   */
  private function get_from_domain_autoconfig($domain)
  {
    $result = ['imap' => [], 'smtp' => []];
    $source = 'domain_autoconfig';
    $score = 90;

    $urls = [
      "https://autoconfig.{$domain}/mail/config-v1.1.xml",
      "https://{$domain}/.well-known/autoconfig/mail/config-v1.1.xml",
    ];
    if ($this->allow_insecure_http) {
      // Anyone on the network path can answer this request.
      $urls[] = "http://autoconfig.{$domain}/mail/config-v1.1.xml";
    }

    foreach ($urls as $url) {
      $xml = $this->http_get($url);

      if ($xml === false || $xml === '') {
        continue;
      }

      $config = $this->parse_xml($xml);
      if ($config === null) {
        continue;
      }

      $result = str_starts_with($url, 'https://')
        ? $this->parse_autoconfig($config, (string) $domain, $source, $score)
        : $this->parse_autoconfig($config, (string) $domain, $source . '_http', self::SCORE_INSECURE_HTTP);

      // If found, don't try more URLs
      if ($result['imap'] !== [] || $result['smtp'] !== []) {
        break;
      }
    }

    return $result;
  }

  /**
   * 6. MX record heuristic
   * Score: 80 (heuristic based on MX)
   * @return array ['imap' => [...], 'smtp' => [...]]
   */
  private function get_from_mx_heuristic($domain)
  {
    $result = ['imap' => [], 'smtp' => []];
    $source = 'mx_heuristic';

    // Collect all checks to run in parallel
    $checks = [];
    /** @var array<string, array{type: string, ssl_type: string, source: string, score: int}> */
    $check_meta = [];

    // Preferred MX hosts
    $mx_hosts = $this->get_mx_hosts($domain);

    if ($mx_hosts !== []) {
      foreach ($mx_hosts as $mx_host) {
        // Add MX host checks for IMAP
        foreach ([
          [993, true,  'ssl'],
          [143, false, 'starttls'],
        ] as [$port, $ssl, $type]) {
          $key = "{$mx_host}:{$port}";
          $checks[] = ['host' => $mx_host, 'port' => $port, 'ssl' => $ssl];
          $check_meta[$key] = ['type' => 'imap', 'ssl_type' => $type, 'source' => $source, 'score' => 80];
        }

        // Add MX host checks for SMTP
        foreach ([
          [465, true,  'ssl'],
          [587, false, 'starttls'],
        ] as [$port, $ssl, $type]) {
          $key = "{$mx_host}:{$port}";
          $checks[] = ['host' => $mx_host, 'port' => $port, 'ssl' => $ssl];
          $check_meta[$key] = ['type' => 'smtp', 'ssl_type' => $type, 'source' => $source, 'score' => 80];
        }
      }
    }

    // Add SPF hosts checks for SMTP
    $spf_hosts = array_slice($this->extract_spf_hosts($domain), 0, self::MAX_SPF_HOSTS);
    foreach ($spf_hosts as $spf_host) {
      foreach ([
        [465, true,  'ssl'],
        [587, false, 'starttls'],
      ] as [$port, $ssl, $type]) {
        $key = "{$spf_host}:{$port}";
        if (!isset($check_meta[$key])) { // Avoid duplicates
          $checks[] = ['host' => $spf_host, 'port' => $port, 'ssl' => $ssl];
          $check_meta[$key] = ['type' => 'smtp', 'ssl_type' => $type, 'source' => $source . '_spf', 'score' => 75];
        }
      }
    }

    if ($checks === []) {
      return $result;
    }

    // Run all checks in parallel
    $tcp_results = $this->get_tcp_info_batch($checks);

    // Process results
    foreach ($tcp_results as $key => $info) {
      $key = (string) $key;
      if (!$info['success'] || !isset($check_meta[$key])) {
        continue;
      }

      $meta = $check_meta[$key];
      $expected_service = $meta['type'];

      if ($info['service'] === $expected_service) {
        $result[$expected_service][] = [
          'host' => $info['host'],
          'port' => $info['port'],
          'ssl' => $meta['ssl_type'],
          'auth' => null,
          'source' => $meta['source'],
          'score' => $meta['score'],
        ];
      }
    }

    return $result;
  }

  /**
   * Extracts host names from the SPF record of a domain ("a", "mx" and
   * "include" mechanisms). Bounded like RFC 7208 asks for: at most
   * MAX_SPF_LOOKUPS DNS lookups per autoDetect() call, every domain is
   * visited once, and only the first SPF record of a domain counts.
   *
   * @param array<string, true> $visited
   * @return list<string>
   */
  private function extract_spf_hosts($domain, int $depth = 0, array &$visited = []): array
  {
    $domain = strtolower((string) $domain);
    if ($depth > 3 || isset($visited[$domain]) || !$this->is_hostname($domain)) {
      return [];
    }
    $visited[$domain] = true;

    $txt_records = $this->spf_dns($domain, 'TXT');
    if (!$txt_records) {
      return [];
    }

    $terms = null;
    foreach ($txt_records as $record) {
      $txt = strtolower(trim((string) ($record['txt'] ?? '')));
      if ($txt === 'v=spf1' || str_starts_with($txt, 'v=spf1 ')) {
        $terms = preg_split('/ +/', $txt, -1, PREG_SPLIT_NO_EMPTY);
        break;
      }
    }
    if (!is_array($terms)) {
      return [];
    }

    $hosts = [];
    foreach (array_slice($terms, 1) as $term) {
      // qualifier, mechanism name, optional ":domain", optional "/cidr"
      $match = [];
      if (preg_match('/^[+?~-]?(a|mx|include)(?::([^\/]+))?(?:\/[0-9\/]*)?$/D', $term, $match) !== 1) {
        continue; // ip4, ip6, exists, ptr, all, modifiers, macros ...
      }
      $mechanism = $match[1];
      $target = rtrim($match[2] ?? '', '.');
      if ($target === '') {
        $target = $domain;
      }
      if (!$this->is_hostname($target)) {
        continue; // macros ("%{d}"), IP literals, anything that is not a host name
      }

      if ($mechanism === 'a') {
        $hosts[] = $target;
      } elseif ($mechanism === 'mx') {
        $hosts = array_merge($hosts, $this->get_mx_hosts($target, true));
      } elseif ($target !== $domain) {
        $hosts = array_merge($hosts, $this->extract_spf_hosts($target, $depth + 1, $visited));
      }

      if (count($hosts) >= (self::MAX_SPF_HOSTS * 4)) {
        break;
      }
    }

    return array_values(array_unique($hosts));
  }

  /**
   * DNS lookup that counts against the SPF lookup budget.
   * @return array|false
   */
  private function spf_dns(string $name, string $type)
  {
    if ($this->spf_lookups >= self::MAX_SPF_LOOKUPS) {
      $this->log('debug', 'SPF lookup budget used up', ['domain' => $name]);
      return false;
    }
    $this->spf_lookups++;

    return $this->get_dns($name, $type);
  }

  /**
   * The preferred MX hosts of a domain (lowest preference value first, at
   * most MAX_MX_HOSTS), lower-cased and limited to valid host names.
   *
   * @return list<string>
   */
  private function get_mx_hosts($domain, bool $count_as_spf = false): array
  {
    $records = $count_as_spf ? $this->spf_dns((string) $domain, 'MX') : $this->get_dns($domain, 'MX');
    if (!$records) {
      return [];
    }
    usort($records, static fn($a, $b) => (int) ($a['pri'] ?? 0) <=> (int) ($b['pri'] ?? 0));

    $hosts = [];
    foreach ($records as $record) {
      $host = strtolower(rtrim((string) ($record['target'] ?? ''), '.'));
      if ($this->is_hostname($host) && !in_array($host, $hosts, true)) {
        $hosts[] = $host;
      }
      if (count($hosts) >= self::MAX_MX_HOSTS) {
        break;
      }
    }

    return $hosts;
  }

  /**
   * Preferred target of a SRV record (lowest priority value), null if there
   * is none or the service is declared as not available (target ".").
   *
   * @return array{host: string, port: int}|null
   */
  private function get_srv_target(string $name): ?array
  {
    $records = $this->get_dns($name, 'SRV');
    if (!$records) {
      return null;
    }
    usort($records, static fn($a, $b) => (int) ($a['pri'] ?? 0) <=> (int) ($b['pri'] ?? 0));

    $host = strtolower(rtrim((string) ($records[0]['target'] ?? ''), '.'));
    $port = (int) ($records[0]['port'] ?? 0);
    if (!$this->is_hostname($host) || $port < 1 || $port > 65_535) {
      return null;
    }

    return ['host' => $host, 'port' => $port];
  }

  /**
   * 7. Standard hostnames guessing + TCP check
   * Score: 50-70 (guessed but verified)
   * @return array ['imap' => [...], 'smtp' => [...]]
   */
  private function get_from_standard_hosts($domain)
  {
    $result = ['imap' => [], 'smtp' => []];
    $source = 'standard_hosts';

    $imap_hosts = [
      "imap.{$domain}",
      "mail.{$domain}",
      $domain,
    ];

    $smtp_hosts = [
      "smtp.{$domain}",
      "mail.{$domain}",
      $domain,
    ];

    $imap_ports = [
      ['port' => 993, 'ssl' => true, 'type' => 'ssl'],
      ['port' => 143, 'ssl' => false, 'type' => 'starttls'],
    ];

    $smtp_ports = [
      ['port' => 465, 'ssl' => true, 'type' => 'ssl'],
      ['port' => 587, 'ssl' => false, 'type' => 'starttls'],
    ];
    if ($this->allow_plain) {
      $smtp_ports[] = ['port' => 25, 'ssl' => false, 'type' => 'plain'];
    }

    // Collect all checks to run in parallel
    $checks = [];
    /** @var array<string, array{type: string, ssl_type: string}> */
    $check_meta = [];

    // Add IMAP checks
    foreach ($imap_hosts as $host) {
      foreach ($imap_ports as $port_config) {
        $key = "{$host}:{$port_config['port']}";
        if (!isset($check_meta[$key])) {
          $checks[] = ['host' => $host, 'port' => $port_config['port'], 'ssl' => $port_config['ssl']];
          $check_meta[$key] = ['type' => 'imap', 'ssl_type' => $port_config['type']];
        }
      }
    }

    // Add SMTP checks
    foreach ($smtp_hosts as $host) {
      foreach ($smtp_ports as $port_config) {
        $key = "{$host}:{$port_config['port']}";
        if (!isset($check_meta[$key])) {
          $checks[] = ['host' => $host, 'port' => $port_config['port'], 'ssl' => $port_config['ssl']];
          $check_meta[$key] = ['type' => 'smtp', 'ssl_type' => $port_config['type']];
        }
      }
    }

    // Run all checks in parallel
    $tcp_results = $this->get_tcp_info_batch($checks);

    // Process results
    foreach ($tcp_results as $key => $info) {
      $key = (string) $key;
      if (!$info['success'] || !isset($check_meta[$key])) {
        continue;
      }

      $meta = $check_meta[$key];
      $expected_service = $meta['type'];

      if ($info['service'] === $expected_service) {
        $score = 70;
        // Check reverse DNS (only for successful connections)
        if (!$this->reverse_dns_matches($info['host'], $domain)) {
          $score -= 15;
        }

        $result[$expected_service][] = [
          'host' => $info['host'],
          'port' => $info['port'],
          'ssl' => $meta['ssl_type'],
          'auth' => null,
          'source' => $source,
          'score' => $score,
        ];
      }
    }

    return $result;
  }

  // ============================================================
  // HELPER FUNCTIONS
  // ============================================================

  /**
   * Splits the caller's input into email address (or null) and domain.
   * The domain must be a host name with at least one dot; IDN domains are
   * converted to their ASCII form if ext-intl is available.
   *
   * @return array{0: string|null, 1: string}|null null if the input is unusable
   */
  private function parse_input(mixed $email_or_domain): ?array
  {
    if (!is_string($email_or_domain) || strlen($email_or_domain) > 320) {
      return null;
    }
    $input = trim($email_or_domain);
    $at = strrpos($input, '@');
    $local = $at === false ? null : substr($input, 0, $at);
    $domain = strtolower($at === false ? $input : substr($input, $at + 1));

    if (preg_match('/[^\x21-\x7e]/', $domain) === 1 && function_exists('idn_to_ascii')) {
      $ascii = @idn_to_ascii($domain);
      $domain = is_string($ascii) ? strtolower($ascii) : $domain;
    }
    if (!$this->is_hostname($domain)) {
      return null;
    }
    if ($local === null) {
      return [null, $domain];
    }
    if ($local === '' || strlen($local) > 64 || preg_match('/[\x00-\x20\x7f]/', $local) === 1) {
      return null;
    }

    return [$local . '@' . $domain, $domain];
  }

  /**
   * Fully qualified ASCII host name: at least two labels of letters, digits
   * and hyphens, the last one not numeric. IP addresses are not host names.
   */
  private function is_hostname(string $host): bool
  {
    return (
      preg_match(
        '/^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/D',
        $host,
      ) === 1
    );
  }

  /**
   * Parses an XML response. Autoconfig and Autodiscover need no DTD, and a
   * DTD is what entity expansion attacks are made of, so documents with one
   * are refused.
   */
  private function parse_xml(mixed $xml): ?\SimpleXMLElement
  {
    if (!is_string($xml) || $xml === '') {
      return null;
    }
    if (stripos($xml, '<!DOCTYPE') !== false || stripos($xml, '<!ENTITY') !== false) {
      $this->log('warning', 'XML response with DTD refused');
      return null;
    }
    $config = @simplexml_load_string($xml, \SimpleXMLElement::class, LIBXML_NONET);

    return $config instanceof \SimpleXMLElement ? $config : null;
  }

  /**
   * Reads the IMAP and SMTP servers from a Mozilla autoconfig document.
   *
   * @return array{imap: list<array<array-key, mixed>>, smtp: list<array<array-key, mixed>>}
   */
  private function parse_autoconfig(\SimpleXMLElement $config, string $domain, string $source, int $score): array
  {
    $result = ['imap' => [], 'smtp' => []];
    $sections = [
      ['imap', 'incomingServer', 'imap'],
      ['smtp', 'outgoingServer', 'smtp'],
    ];

    foreach ($sections as [$service, $element, $type]) {
      $count = 0;
      foreach ($config->emailProvider->$element ?? [] as $server) {
        if (++$count > self::MAX_XML_SERVERS) {
          break;
        }
        if ((string) $server['type'] !== $type) {
          continue;
        }
        $result[$service][] = [
          'host' => str_ireplace('%EMAILDOMAIN%', $domain, (string) $server->hostname),
          'port' => (int) (string) $server->port,
          'ssl' => $this->parse_socket_type((string) $server->socketType),
          'auth' => (string) $server->authentication,
          'source' => $source,
          'score' => $score,
        ];
      }
    }

    return $result;
  }

  /**
   * Drops candidates that are not usable or not safe to hand to a caller:
   * the host must be a host name (no IP literal, no special characters),
   * the port a valid port and the transport security a known value.
   * Candidates without TLS are dropped unless `allow_plain` is set.
   *
   * @param array<array<array-key, mixed>> $candidates
   * @return list<array<array-key, mixed>>
   */
  private function filter_candidates(array $candidates): array
  {
    $valid = [];
    foreach ($candidates as $c) {
      $host = strtolower(rtrim((string) ($c['host'] ?? ''), '.'));
      $port = (int) ($c['port'] ?? 0);
      $ssl = $c['ssl'] ?? null;
      $problem = match (true) {
        !$this->is_hostname($host) => 'host is not a host name',
        $port < 1 || $port > 65_535 => 'port out of range',
        !in_array($ssl, ['ssl', 'starttls', 'plain'], true) => 'unknown transport security',
        $ssl === 'plain' && !$this->allow_plain => 'no transport encryption',
        default => null,
      };
      if ($problem !== null) {
        $this->log('debug', 'Candidate dropped', [
          'reason' => $problem,
          'host' => substr($host, 0, 80),
          'source' => (string) ($c['source'] ?? ''),
        ]);
        continue;
      }

      $auth = $c['auth'] ?? null;
      $c['host'] = $host;
      $c['port'] = $port;
      $c['auth'] = is_string($auth) && preg_match('/^[A-Za-z0-9_-]{1,40}$/D', $auth) === 1 ? $auth : null;
      if ($ssl === 'plain') {
        $c['score'] = min((int) $c['score'], self::SCORE_PLAIN);
      }
      $valid[] = $c;
    }

    return $valid;
  }

  /**
   * Cache access
   */
  private function cache_get(string $key): mixed
  {
    if (!isset($this->cache[$key])) {
      return null;
    }

    $this->log('debug', 'Cache hit', ['key' => $key]);
    return $this->cache[$key];
  }

  private function cache_set(string $key, mixed $value): void
  {
    $this->cache[$key] = $value;
  }

  /**
   * HTTP GET request (cached). SSRF guard, pinning and redirects: SafeHttp.
   */
  private function http_get($url)
  {
    $cache_key = 'http:' . $url;
    $cached = $this->cache_get($cache_key);
    if ($cached !== null) {
      return $cached;
    }

    $this->log('debug', 'HTTP GET', ['url' => $url]);
    $response = $this->http->get((string) $url);
    $this->cache_set($cache_key, $response);
    return $response;
  }

  /**
   * HTTP POST request (cached). SSRF guard, pinning and redirects: SafeHttp.
   */
  private function http_post($url, $body, $content_type = 'application/x-www-form-urlencoded')
  {
    $cache_key = 'http_post:' . hash('sha256', $url . "\0" . $body);
    $cached = $this->cache_get($cache_key);
    if ($cached !== null) {
      return $cached;
    }

    $this->log('debug', 'HTTP POST', ['url' => $url]);
    $response = $this->http->post((string) $url, (string) $body, (string) $content_type);
    $this->cache_set($cache_key, $response);
    return $response;
  }

  /**
   * Deduplicates candidates by host+port+transport security.
   * A candidate confirmed by several different sources gets a bonus.
   *
   * @param list<array<array-key, mixed>> $candidates
   * @return list<array<array-key, mixed>>
   */
  private function deduplicate(array $candidates): array
  {
    $unique = [];

    foreach ($candidates as $c) {
      $key = strtolower($c['host']) . ':' . $c['port'] . ':' . $c['ssl'];

      if (!isset($unique[$key])) {
        $c['sources'] = [$c['source']];
        $c['match_count'] = 1;
        $c['base_score'] = $c['score'];
        $unique[$key] = $c;
        continue;
      }

      $existing = $unique[$key];
      $existing['base_score'] = max($existing['base_score'], $c['score']);
      if ($existing['auth'] === null) {
        $existing['auth'] = $c['auth'];
      }
      // Only another source counts as confirmation, not the same one twice
      if (!in_array($c['source'], $existing['sources'], true)) {
        $existing['sources'][] = $c['source'];
        $existing['match_count'] = count($existing['sources']);
      }
      $bonus = ($existing['match_count'] - 1) * 5; // +5 per additional source
      $existing['score'] = min(100, $existing['base_score'] + $bonus); // Max 100

      $unique[$key] = $existing;
    }

    /** @var list<array<array-key, mixed>> $result */
    $result = [];
    foreach ($unique as $c) {
      unset($c['base_score']);
      $result[] = $c;
    }

    return $result;
  }

  /**
   * Parses socketType from autoconfig XML. Unknown values yield null (the
   * candidate is dropped) instead of silently meaning "no encryption".
   */
  private function parse_socket_type($type): ?string
  {
    return match (strtoupper(trim((string) $type))) {
      'SSL' => 'ssl',
      'STARTTLS' => 'starttls',
      'PLAIN' => 'plain',
      default => null,
    };
  }

  /**
   * Reads a specific DNS record (cached)
   * @param string $domain The domain
   * @param string $type The DNS record type (A, AAAA, MX, TXT, CNAME, NS, SOA, SRV, etc.)
   * @return array|false Array with DNS records or false on error
   */
  private function get_dns($domain, $type = 'A')
  {
    $type = strtoupper($type);

    $cache_key = "dns:{$domain}:{$type}";
    $cached = $this->cache_get($cache_key);
    if ($cached !== null) {
      /** @var array|false $cached */
      return $cached;
    }

    $type_map = [
      'A' => DNS_A,
      'AAAA' => DNS_AAAA,
      'MX' => DNS_MX,
      'TXT' => DNS_TXT,
      'CNAME' => DNS_CNAME,
      'NS' => DNS_NS,
      'SOA' => DNS_SOA,
      'SRV' => DNS_SRV,
      'PTR' => DNS_PTR,
      'ANY' => DNS_ANY,
    ];

    if (!isset($type_map[$type])) {
      return false;
    }

    // No new lookups once the time budget is used up (not cached)
    if (microtime(true) >= $this->deadline || str_contains($domain, "\0")) {
      return false;
    }

    $this->log('debug', 'DNS lookup', ['domain' => $domain, 'type' => $type]);

    $records = @dns_get_record($domain, $type_map[$type]);

    if ($records === false || $records === []) {
      $this->cache_set($cache_key, false);
      return false;
    }

    $this->cache_set($cache_key, $records);
    return $records;
  }

  /**
   * Reverse DNS lookup - returns hostname for an IP
   * @param string $domain_or_ip Domain or IP address
   * @return string|false Hostname or false on error
   */
  private function get_reverse_dns($domain_or_ip)
  {
    if (microtime(true) >= $this->deadline) {
      return false;
    }

    // Check if it's an IP
    $ip = $domain_or_ip;
    if (!filter_var($domain_or_ip, FILTER_VALIDATE_IP)) {
      // Domain -> resolve IP first
      $ip = @gethostbyname($domain_or_ip);
      if ($ip === $domain_or_ip) {
        return false; // Could not resolve
      }
    }

    $hostname = @gethostbyaddr($ip);

    // gethostbyaddr returns the IP if no PTR exists
    if ($hostname === $ip) {
      return false;
    }

    return $hostname;
  }

  /**
   * Checks if reverse DNS of host matches the domain
   * @param string $host The host
   * @param string $domain The expected domain
   * @return bool True if reverse DNS matches the domain
   */
  private function reverse_dns_matches($host, $domain)
  {
    $reverse = $this->get_reverse_dns($host);

    if ($reverse === false) {
      return false;
    }

    // Check if domain is contained in reverse DNS
    // e.g. "mail.example.com" contains "example.com"
    $reverse = strtolower($reverse);
    $domain = strtolower($domain);

    // Exact match or ends with .domain
    if ($reverse === $domain || str_ends_with($reverse, ".{$domain}")) {
      return true;
    }

    return false;
  }

  /**
   * Batch TCP check - tests multiple host/port combinations in parallel
   *
   * Fully non-blocking state machine (connect -> optional TLS handshake ->
   * banner read) with hard deadlines. The connect MUST use the tcp://
   * transport: the ssl:// wrapper does not support STREAM_CLIENT_ASYNC_CONNECT
   * and silently falls back to a synchronous connect + handshake that ignores
   * the timeout argument (observed: 20s+ per check against firewalled hosts,
   * hanging PHP-FPM workers indefinitely). TLS is therefore negotiated after
   * the async connect via non-blocking stream_socket_enable_crypto().
   *
   * @param array $checks Array of ['host' => ..., 'port' => ..., 'ssl' => bool]
   * @return array Results indexed by "host:port"
   */
  private function get_tcp_info_batch(array $checks): array
  {
    $results = [];
    $sockets = [];
    $socket_meta = [];

    if (count($checks) > self::MAX_TCP_CHECKS) {
      $this->log('warning', 'Too many TCP checks, list truncated', [
        'requested' => count($checks),
        'max' => self::MAX_TCP_CHECKS,
      ]);
      $checks = array_slice($checks, 0, self::MAX_TCP_CHECKS);
    }

    // Resolve every host once, before the deadlines start: gethostbyname()
    // blocks and must not eat the connect window of the other checks.
    /** @var array<string, string|null> $resolved host => checked IPv4 address, null if unusable */
    $resolved = [];
    /** @var array<string, string> $resolve_errors */
    $resolve_errors = [];
    foreach ($checks as $check) {
      $host = (string) $check['host'];
      if (array_key_exists($host, $resolved)) {
        continue;
      }
      $resolved[$host] = null;

      // Host names only. An IP literal would be parsed by the tcp:// URL in
      // unexpected ways ("0:25::1" becomes host 0, port 25).
      if (!$this->is_hostname(strtolower($host))) {
        $resolve_errors[$host] = 'Not a host name';
        continue;
      }
      if (microtime(true) >= $this->deadline) {
        $resolve_errors[$host] = 'Time budget used up';
        continue;
      }
      $ip = @gethostbyname($host);
      if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
        $resolve_errors[$host] = 'DNS resolution failed';
        continue;
      }

      // SSRF protection: block private IPs
      if (!$this->allow_private_ips && $this->is_private_ip($ip)) {
        $resolve_errors[$host] = 'Private IP blocked';
        $this->log('warning', 'Blocked TCP connection to private IP', ['host' => $host, 'ip' => $ip]);
        continue;
      }
      $resolved[$host] = $ip;
    }

    $now = microtime(true);
    $connect_deadline = min($now + $this->timeout_tcp, $this->deadline);
    // Extra window after connect for TLS handshake + banner
    $banner_window = 1.0;
    $hard_deadline = $connect_deadline + $banner_window;

    // Initialize results and prepare connections
    foreach ($checks as $check) {
      $host = (string) $check['host'];
      $port = (int) $check['port'];
      $use_ssl = (bool) ($check['ssl'] ?? false);
      $key = "{$host}:{$port}";

      $results[$key] = [
        'host' => $host,
        'port' => $port,
        'success' => false,
        'banner' => null,
        'service' => 'unknown',
        'ssl' => $use_ssl,
        'error' => null,
      ];

      $ip = $resolved[$host] ?? null;
      if ($ip === null) {
        $results[$key]['error'] = $resolve_errors[$host] ?? 'DNS resolution failed';
        continue;
      }
      if ($port < 1 || $port > 65_535 || $now >= $connect_deadline) {
        $results[$key]['error'] = 'Skipped';
        continue;
      }

      // peer_name: we connect to the IP, so SNI + certificate verification
      // need the original hostname.
      $context = stream_context_create([
        'ssl' => [
          'verify_peer' => $this->verify_ssl,
          'verify_peer_name' => $this->verify_ssl,
          'allow_self_signed' => !$this->verify_ssl,
          'peer_name' => $host,
        ],
      ]);

      $errno = null;
      $errstr = null;

      // Non-blocking connect (always tcp://, see docblock). $ip is a checked
      // IPv4 address, so the URL cannot be read as anything else.
      $socket = @stream_socket_client(
        "tcp://{$ip}:{$port}",
        $errno,
        $errstr,
        0, // 0 timeout for non-blocking
        STREAM_CLIENT_CONNECT | STREAM_CLIENT_ASYNC_CONNECT,
        $context,
      );

      if ($socket === false) {
        $results[$key]['error'] = "{$errno}: {$errstr}";
        continue;
      }

      stream_set_blocking($socket, false);
      $sockets[$key] = $socket;
      $socket_meta[$key] = [
        'state' => 'connecting',
        'ssl' => $use_ssl,
        'deadline' => $connect_deadline,
      ];
    }

    while ($sockets !== [] && microtime(true) < $hard_deadline) {
      $read = [];
      $write = [];
      $except = null;

      foreach ($sockets as $key => $socket) {
        $state = $socket_meta[$key]['state'];
        if ($state === 'connecting') {
          $write[$key] = $socket;
        } elseif ($state === 'tls') {
          // Waiting for the server's handshake messages. Not in the write
          // set: the socket is nearly always writable, which would turn
          // this loop into a busy loop. The handshake is retried on every
          // pass (at the latest after one select slice).
          $read[$key] = $socket;
        } else { // banner
          $read[$key] = $socket;
        }
      }

      // Short select slices so per-socket deadlines are enforced even when
      // nothing becomes ready.
      $select_result = @stream_select($read, $write, $except, 0, 200_000);

      if ($select_result === false) {
        $this->log('warning', 'stream_select failed, TCP checks aborted', ['open' => count($sockets)]);
        break;
      }

      $now = microtime(true);
      $ready = $read + $write; // stream_select preserves keys

      foreach ($sockets as $key => $socket) {
        if (array_key_exists($key, $ready) || $socket_meta[$key]['state'] === 'tls') {
          if ($socket_meta[$key]['state'] === 'connecting') {
            // Async connect finished - distinguish success from refusal
            if (@stream_socket_get_name($socket, true) === false) {
              $results[$key]['error'] = 'Connection failed';
              fclose($socket);
              unset($sockets[$key]);
              continue;
            }
            $socket_meta[$key]['state'] = $socket_meta[$key]['ssl'] ? 'tls' : 'banner';
            $socket_meta[$key]['deadline'] = $now + $banner_window;
            if (!$socket_meta[$key]['ssl']) {
              $results[$key]['success'] = true;
            }
          }

          if ($socket_meta[$key]['state'] === 'tls') {
            $crypto = @stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
            if ($crypto === true) {
              $socket_meta[$key]['state'] = 'banner';
              $results[$key]['success'] = true;
            } elseif ($crypto === false) {
              $results[$key]['error'] = 'TLS handshake failed';
              fclose($socket);
              unset($sockets[$key]);
              continue;
            }

            // 0: handshake in progress, retry on next loop iteration
          }

          if ($socket_meta[$key]['state'] === 'banner' && array_key_exists($key, $read)) {
            $banner = @fread($socket, 4096);
            if (is_string($banner) && strlen($banner) > 0) {
              $results[$key]['banner'] = trim($banner);
              $results[$key]['service'] = $this->detect_service($banner, $results[$key]['port']);
              fclose($socket);
              unset($sockets[$key]);
              continue;
            }
            if (feof($socket)) {
              // Server closed without banner - connection itself succeeded
              fclose($socket);
              unset($sockets[$key]);
              continue;
            }
          }
        }

        // Per-socket deadline
        if ($now >= $socket_meta[$key]['deadline']) {
          if ($socket_meta[$key]['state'] === 'connecting') {
            $results[$key]['error'] = 'Connection timed out';
          } elseif ($socket_meta[$key]['state'] === 'tls') {
            $results[$key]['error'] = 'TLS handshake timed out';
          }
          // banner state: no banner received, but connect succeeded
          fclose($socket);
          unset($sockets[$key]);
        }
      }
    }

    // Close remaining sockets (hard deadline reached)
    foreach ($sockets as $key => $socket) {
      if (!$results[$key]['success']) {
        $results[$key]['error'] = 'Connection timed out';
      }
      @fclose($socket);
    }

    return $results;
  }

  /**
   * Checks if an IP address is private/internal (see SafeHttp::isBlockedIp)
   * @param string $ip The IP address to check
   * @return bool True if the IP must not be contacted
   */
  private function is_private_ip(string $ip): bool
  {
    return SafeHttp::isBlockedIp($ip) && !SafeHttp::ipInList($ip, $this->trusted_ips);
  }

  /**
   * Detects the service based on the banner
   */
  private function detect_service($banner, $port)
  {
    $banner_lower = strtolower($banner);

    // SSH
    if (str_starts_with($banner, 'SSH-')) {
      return 'ssh';
    }

    // SMTP
    if (
      preg_match('/^220\s/', $banner)
      && (
        str_contains($banner_lower, 'smtp')
        || str_contains($banner_lower, 'mail')
        || str_contains($banner_lower, 'esmtp')
        || in_array($port, [25, 465, 587], true)
      )
    ) {
      return 'smtp';
    }

    // IMAP
    if (
      preg_match('/^\*\s*OK/i', $banner)
      && (str_contains($banner_lower, 'imap') || in_array($port, [143, 993], true))
    ) {
      return 'imap';
    }

    // POP3
    if (preg_match('/^\+OK/i', $banner) && (str_contains($banner_lower, 'pop') || in_array($port, [110, 995], true))) {
      return 'pop3';
    }

    return 'unknown';
  }
}
