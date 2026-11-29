<?php

/**
 * Self-contained checks for AutoDetector (no PHPUnit, no network needed):
 *
 *   php tests/auto_detector_test.php
 *
 * DNS answers are placed in the detector's cache and the time budget is set
 * to "used up", so nothing is looked up for real.
 */

declare(strict_types=1);

require __DIR__ . '/../src/SafeHttp.php';
require __DIR__ . '/../src/AutoDetector.php';

use MailAutodetect\AutoDetector;

$failures = 0;
$checks = 0;

$assert = static function (mixed $condition, string $label) use (&$failures, &$checks): void {
  $checks++;
  if ($condition === true) {
    echo "ok   {$label}\n";
    return;
  }
  $failures++;
  echo "FAIL {$label}\n";
};

/**
 * Calls a private method.
 *
 * @throws ReflectionException
 */
function call_private(AutoDetector $detector, string $method, mixed ...$args): mixed
{
  return (new ReflectionMethod($detector, $method))->invoke($detector, ...$args);
}

/**
 * Detector that only sees the given DNS records ("name:TYPE" => records).
 *
 * @param array<string, mixed> $dns
 * @param array<string, mixed> $options
 * @throws ReflectionException
 */
function offline_detector(array $dns, array $options = []): AutoDetector
{
  $detector = new AutoDetector($options);
  $cache = [];
  foreach ($dns as $key => $records) {
    $cache['dns:' . $key] = $records;
  }
  (new ReflectionProperty($detector, 'cache'))->setValue($detector, $cache);
  (new ReflectionProperty($detector, 'deadline'))->setValue($detector, 0.0);
  return $detector;
}

/**
 * @return list<array{target: string, pri: int}>
 */
function mx_records(string ...$targets): array
{
  $records = [];
  foreach (array_values($targets) as $index => $target) {
    $records[] = ['target' => $target, 'pri' => ($index + 1) * 10];
  }
  return $records;
}

$call = call_private(...);
$offline = offline_detector(...);
$mx = mx_records(...);
$spf = static fn(string $record): array => [['txt' => $record]];

// --- input ------------------------------------------------------------------
$detector = new AutoDetector();
$inputs = [
  'user@example.com' => ['user@example.com', 'example.com'],
  ' User@Example.COM ' => ['User@example.com', 'example.com'],
  'example.com' => [null, 'example.com'],
  'a@b@example.com' => ['a@b@example.com', 'example.com'],
];
foreach ($inputs as $input => $expected) {
  $assert($call($detector, 'parse_input', $input) === $expected, "input accepted: {$input}");
}
$rejected = [
  'empty string' => '',
  'only local part' => 'user@',
  'single label' => 'localhost',
  'IPv4 literal' => '127.0.0.1',
  'decimal IPv4' => '2130706433',
  'IPv6 literal read as host:port' => '0:25::1',
  'bracketed IPv6' => 'user@[::1]',
  'trailing dot' => 'user@example.com.',
  'percent-encoded label' => 'user@%61.example.com',
  'path traversal' => 'x/../../admin?',
  'port' => 'example.com:8443',
  'fragment' => 'example.com#',
  'CRLF' => "example.com\r\nX: y",
  'NUL byte' => "exa\0mple.com",
  'markup' => 'user@<script>.example.com',
  'space in local part' => 'us er@example.com',
  'very long input' => str_repeat('a', 400) . '.com',
  'array' => ['x'],
  'null' => null,
  'integer' => 123,
];
foreach ($rejected as $label => $input) {
  $assert($call($detector, 'parse_input', $input) === null, "input rejected: {$label}");
  $assert($detector->autoDetect($input) === ['imap' => [], 'smtp' => []], "autoDetect returns empty result: {$label}");
}

// --- XML --------------------------------------------------------------------
$entity_bomb =
  '<?xml version="1.0"?><!DOCTYPE c [<!ENTITY a "'
  . str_repeat('A', 1000)
  . '">]>'
  . '<clientConfig><emailProvider><incomingServer type="imap"><hostname>'
  . str_repeat('&a;', 100)
  . '</hostname><port>993</port><socketType>SSL</socketType></incomingServer></emailProvider></clientConfig>';
$assert($call($detector, 'parse_xml', $entity_bomb) === null, 'XML with DOCTYPE is refused');
$assert($call($detector, 'parse_xml', '<!doctype x><x/>') === null, 'XML with lower-case doctype is refused');
$assert($call($detector, 'parse_xml', 'not xml') === null, 'broken XML yields null');
$assert($call($detector, 'parse_xml', false) === null, 'failed download yields null');

$servers = '';
for ($i = 0; $i < 50; $i++) {
  $servers .=
    "<incomingServer type=\"imap\"><hostname>imap{$i}.example.com</hostname><port>993</port>"
    . '<socketType>SSL</socketType><authentication>password-cleartext</authentication></incomingServer>';
}
$autoconfig = <<<XML
  <clientConfig version="1.1"><emailProvider id="example.com">
    {$servers}
    <outgoingServer type="smtp"><hostname>smtp.%EMAILDOMAIN%</hostname><port>465</port><socketType>SSL</socketType></outgoingServer>
    <outgoingServer type="smtp"><hostname>127.0.0.1</hostname><port>6379</port><socketType>SSL</socketType></outgoingServer>
    <outgoingServer type="smtp"><hostname>mail.example.com</hostname><port>587</port><socketType>TLS</socketType></outgoingServer>
    <outgoingServer type="smtp"><hostname>mail.example.com</hostname><port>25</port><socketType>plain</socketType></outgoingServer>
  </emailProvider></clientConfig>
  XML;
$config = $call($detector, 'parse_xml', $autoconfig);
$parsed = $call($detector, 'parse_autoconfig', $config, 'example.com', 'test', 90);
$assert(count($parsed['imap']) === 20, 'at most 20 server elements are read');
$smtp = $call($detector, 'filter_candidates', $parsed['smtp']);
$assert(
  array_column($smtp, 'host') === ['smtp.example.com'],
  'only the valid TLS candidate survives (placeholder replaced; IP, unknown socketType and plain dropped)',
);

// --- candidates -------------------------------------------------------------
$candidate = static fn(array $overrides): array => array_merge([
  'host' => 'imap.example.com',
  'port' => 993,
  'ssl' => 'ssl',
  'auth' => null,
  'source' => 'test',
  'score' => 90,
], $overrides);
$dropped = [
  'IPv4 host' => ['host' => '169.254.169.254'],
  'IPv6 host' => ['host' => '::1'],
  'localhost' => ['host' => 'localhost'],
  'empty host' => ['host' => ''],
  'markup in host' => ['host' => '<script>alert(1)</script>'],
  'CRLF in host' => ['host' => "evil.example.com\r\nInjected: x"],
  'flags in host' => ['host' => 'x.example.com/novalidate-cert'],
  'URL as host' => ['host' => 'file:///etc/passwd'],
  'port 0' => ['port' => 0],
  'negative port' => ['port' => -1],
  'port too large' => ['port' => 99_999_999],
  'unknown transport security' => ['ssl' => null],
  'plain transport' => ['ssl' => 'plain'],
];
foreach ($dropped as $label => $overrides) {
  $assert($call($detector, 'filter_candidates', [$candidate($overrides)]) === [], "candidate dropped: {$label}");
}
$kept = $call($detector, 'filter_candidates', [
  $candidate(['host' => 'IMAP.Example.COM.', 'auth' => "'; DROP TABLE accounts;--"]),
]);
$assert(
  $kept[0]['host'] === 'imap.example.com' && $kept[0]['auth'] === null,
  'host is normalized, odd auth value removed',
);
$with_plain = new AutoDetector(['allow_plain' => true]);
$plain = $call($with_plain, 'filter_candidates', [$candidate(['ssl' => 'plain', 'score' => 95])]);
$assert(count($plain) === 1 && $plain[0]['score'] === 30, 'allow_plain keeps plain candidates with a capped score');

$assert($call($detector, 'parse_socket_type', 'SSL') === 'ssl', 'socketType SSL');
$assert($call($detector, 'parse_socket_type', 'starttls') === 'starttls', 'socketType STARTTLS');
$assert($call($detector, 'parse_socket_type', 'bogus') === null, 'unknown socketType is not "plain"');
$assert($call($detector, 'parse_socket_type', '') === null, 'empty socketType is not "plain"');

$same = $call($detector, 'deduplicate', [$candidate([]), $candidate([]), $candidate([])]);
$assert(
  count($same) === 1 && $same[0]['score'] === 90 && $same[0]['match_count'] === 1,
  'the same source three times gives no bonus',
);
$two = $call($detector, 'deduplicate', [$candidate([]), $candidate(['source' => 'other', 'score' => 80])]);
$assert(count($two) === 1 && $two[0]['score'] === 95 && $two[0]['match_count'] === 2, 'a second source gives +5');
$modes = $call($detector, 'deduplicate', [$candidate([]), $candidate(['ssl' => 'starttls'])]);
$assert(count($modes) === 2, 'different transport security is not merged');

// --- known MX ---------------------------------------------------------------
$known = [
  'mx00.kundenserver.web.de.' => 'imap.web.de',
  'aspmx.l.google.com' => 'imap.gmail.com',
  'GMX.NET' => 'imap.gmx.net',
];
foreach ($known as $target => $imap_host) {
  $result = $call($offline(['d.example:MX' => $mx($target)]), 'get_from_known_mx', 'd.example');
  $assert(($result['imap'][0]['host'] ?? null) === $imap_host, "known MX: {$target}");
}
$unknown = [
  'mail.cobweb.de',
  'mx1.notgmx.net',
  'mx.astrato.de',
  'mx.mailbox.organic',
  'aspmx.l.google.com.attacker.example',
  'mx.zoho.com.attacker.example',
  'mx.protonmail.ch.attacker.example',
  'mail.protonmail.ch',
];
foreach ($unknown as $target) {
  $result = $call($offline(['d.example:MX' => $mx($target)]), 'get_from_known_mx', 'd.example');
  $assert($result === ['imap' => [], 'smtp' => []], "no known-MX match: {$target}");
}
$many = $offline(['d.example:MX' => $mx('a.example.net', 'b.example.net', 'c.example.net', 'mx.web.de')]);
$assert($call($many, 'get_from_known_mx', 'd.example')['imap'] === [], 'only the three preferred MX hosts count');
$assert(
  $call($offline(['d.example:MX' => $mx('127.0.0.1', '0:25::1', 'ok.example.net')]), 'get_mx_hosts', 'd.example') === [
    'ok.example.net',
  ],
  'MX targets that are not host names are ignored',
);

// --- SRV --------------------------------------------------------------------
$srv = static fn(string $target, int $port, int $pri = 0): array => [
  'target' => $target,
  'port' => $port,
  'pri' => $pri,
];
$srv_cases = [
  'service not available (".")' => [$srv('.', 0)],
  'localhost' => [$srv('localhost', 6379)],
  'IP literal' => [$srv('169.254.169.254', 80)],
  'port 0' => [$srv('imap.example.com', 0)],
  'markup' => [$srv('<script>.example.com', 993)],
];
foreach ($srv_cases as $label => $records) {
  $result = $call($offline(['_imaps._tcp.d.example:SRV' => $records]), 'get_srv_target', '_imaps._tcp.d.example');
  $assert($result === null, "SRV ignored: {$label}");
}
$preferred = $offline(['_imaps._tcp.d.example:SRV' => [
  $srv('b.example.com.', 993, 20),
  $srv('A.example.com.', 993, 10),
]]);
$assert(
  $call($preferred, 'get_srv_target', '_imaps._tcp.d.example') === ['host' => 'a.example.com', 'port' => 993],
  'SRV: lowest priority value wins',
);

// --- SPF --------------------------------------------------------------------
$spf_cases = [
  'v=spf1 a mx -all' => ['d.example', 'mx.d.example'],
  'v=spf1 +a:mail.example.net/24 ~all' => ['mail.example.net'],
  'v=spf1 A:Mail.Example.NET -all' => ['mail.example.net'],
  'v=spf1 ip6:2001:db8:a:b::1 -all' => [],
  'v=spf1 ip6:2001:db8::a -all' => [],
  'v=spf1 include:a.example.net -all' => [],
  'v=spf1 exists:%{i}.a.example.net -all' => [],
  'v=spf1 ptr:data:x.example.net -all' => [],
  'v=spf1 exp=explain.a:b.example.net -all' => [],
  'v=spf1 a:%{d} a:%{ir}.%{v}._spf.%{d2} -all' => [],
  'v=spf1 a:0:25::1 a:db:5432::1 a:127.0.0.1 -all' => [],
  'v=spf1 a:<script>alert(1)</script> a:../../etc -all' => [],
  'v=spf10 a:x.example.net -all' => [],
];
foreach ($spf_cases as $record => $expected) {
  $detector = $offline(['d.example:TXT' => $spf($record), 'd.example:MX' => $mx('mx.d.example')]);
  $assert($call($detector, 'extract_spf_hosts', 'd.example') === $expected, "SPF: {$record}");
}
$first_only = $offline([
  'd.example:TXT' => [
    ['txt' => 'unrelated'],
    ['txt' => 'v=spf1 a:one.example.net -all'],
    ['txt' => 'v=spf1 a:two.example.net -all'],
  ],
]);
$assert(
  $call($first_only, 'extract_spf_hosts', 'd.example') === ['one.example.net'],
  'SPF: only the first record counts',
);

$fanout = [
  'd.example:TXT' => $spf(
    'v=spf1 '
    . implode(' ', array_map(static fn(int $i): string => "include:i{$i}.example.net", range(1, 50)))
    . ' -all',
  ),
];
for ($i = 1; $i <= 50; $i++) {
  $fanout["i{$i}.example.net:TXT"] = $spf("v=spf1 a:h{$i}.example.net include:d.example include:i1.example.net -all");
}
$detector = $offline($fanout);
$hosts = $call($detector, 'extract_spf_hosts', 'd.example');
$lookups = (new ReflectionProperty($detector, 'spf_lookups'))->getValue($detector);
$assert($lookups === 10, "SPF with 50 includes spends 10 DNS lookups (spent: {$lookups})");
$assert(count($hosts) === 9, 'SPF hosts come only from the records that were read');

// --- TCP probes -------------------------------------------------------------
$detector = new AutoDetector(['timeout_tcp' => 1]);
$literals = ['0:25::1', 'db:5432::1', '127.0.0.1', '::1', '2130706433', 'localhost', "a.example.com\n"];
$results = $call($detector, 'get_tcp_info_batch', array_map(static fn(string $host): array => [
  'host' => $host,
  'port' => 587,
  'ssl' => false,
], $literals));
foreach ($literals as $host) {
  $result = $results["{$host}:587"];
  $assert(
    $result['success'] === false && $result['error'] === 'Not a host name',
    'TCP probe refuses: ' . addcslashes($host, "\0..\37"),
  );
}
$too_many = [];
for ($i = 0; $i < 100; $i++) {
  $too_many[] = ['host' => "not-a-hostname-{$i}", 'port' => 993, 'ssl' => true];
}
$assert(count($call($detector, 'get_tcp_info_batch', $too_many)) === 32, 'at most 32 TCP checks per batch');

// --- logging ----------------------------------------------------------------
$logger = new class {
  /** @var list<string> */
  public array $lines = [];

  public function __call(string $level, array $arguments): void
  {
    $this->lines[] = $level . ' ' . var_export($arguments, true);
  }
};
$detector = new AutoDetector([
  'logger' => $logger,
  'timeout_total' => 1,
  'resolver' => static fn(string $_host): array => [],
]);
(new ReflectionMethod($detector, 'log'))->invoke($detector, 'info', 'test', ['value' => "a\r\nb", 'n' => 1]);
$assert(str_contains($logger->lines[0], 'a??b'), 'control characters are removed from log context');
$detector->autoDetect("secret.user@\x7f");
$assert(!str_contains(implode("\n", $logger->lines), 'secret.user'), 'rejected input is not logged');

echo "\n{$checks} checks, {$failures} failures\n";
exit($failures === 0 ? 0 : 1);
