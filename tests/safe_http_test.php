<?php

/**
 * Self-contained checks for the SSRF guard (no PHPUnit needed):
 *
 *   php tests/safe_http_test.php
 *
 * Starts a PHP built-in server on 127.0.0.1 for the redirect cases.
 */

declare(strict_types=1);

require __DIR__ . '/../src/SafeHttp.php';

use MailAutodetect\SafeHttp;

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

// --- address ranges --------------------------------------------------------
$blocked = [
  '127.0.0.1',
  '127.255.255.254',
  '10.0.0.1',
  '172.16.0.1',
  '172.31.255.255',
  '192.168.1.1',
  '169.254.169.254',
  '100.64.0.1',
  '0.0.0.0',
  '224.0.0.1',
  '255.255.255.255',
  '198.18.0.1',
  '::1',
  '::',
  'fd00::1',
  'fc00::1',
  'fe80::1',
  'ff02::1',
  'fec0::1',
  '::ffff:127.0.0.1',
  '::ffff:169.254.169.254',
  '64:ff9b::7f00:1',
  '2002:7f00:1::',
  '::127.0.0.1',
  '2001:0:4136:e378::1',
  'not-an-ip',
  '',
  "8.8.8.8\0",
  '0:25::1',
  'db:5432::1',
  '::ffff:0:7f00:1',
  '64:ff9b:1::7f00:1',
  '3fff::1',
  '5f00::1',
  '2001:10::1',
  '4000::1',
  '168.63.129.16',
];
foreach ($blocked as $ip) {
  $assert(SafeHttp::isBlockedIp($ip), "blocked: {$ip}");
}
$public = [
  '8.8.8.8',
  '1.1.1.1',
  '172.32.0.1',
  '100.128.0.1',
  '2a00:1450:4001:80b::200e',
  '::ffff:8.8.8.8',
  '2002:0808:0808::1',
];
foreach ($public as $ip) {
  $assert(!SafeHttp::isBlockedIp($ip), "public: {$ip}");
}

// --- URL checks with a fake resolver ---------------------------------------
$dns = [
  'public.test' => ['93.184.216.34'],
  'mixed.test' => ['93.184.216.34', '10.0.0.5'],
  'v6.test' => ['2a00:1450:4001:80b::200e', 'fd12::1'],
  'meta.test' => ['169.254.169.254'],
];
$client = new SafeHttp(['resolver' => static fn(string $host): array => $dns[$host] ?? []]);
$assert(is_array($client->check('https://public.test/x')), 'public host passes');
$assert(is_string($client->check('https://mixed.test/x')), 'host with one private address is rejected');
$assert(is_string($client->check('https://v6.test/x')), 'host with private IPv6 address is rejected');
$assert(is_string($client->check('http://meta.test/latest/meta-data')), 'metadata address is rejected');
$assert(is_string($client->check('http://127.0.0.1/')), 'loopback literal is rejected');
$assert(is_string($client->check('http://[::1]/')), 'IPv6 loopback literal is rejected');
$assert(is_string($client->check('http://[::ffff:7f00:1]/')), 'IPv4-mapped loopback literal is rejected');
$assert(is_string($client->check('https://public.test:5054/')), 'non-standard port is rejected');
$assert(is_string($client->check('ftp://public.test/')), 'ftp is rejected');
$assert(is_string($client->check('file:///etc/passwd')), 'file is rejected');
$assert(is_string($client->check('gopher://public.test/')), 'gopher is rejected');
$assert(is_string($client->check('https://user:pw@public.test/')), 'userinfo is rejected');
$assert(is_string($client->check('https://unknown.test/')), 'unresolvable host is rejected');
$assert($client->get('http://127.0.0.1/') === false, 'GET to loopback returns false');

// --- host spellings that curl and parse_url() read differently ---------------
$any = new SafeHttp(['resolver' => static fn(string $_host): array => ['93.184.216.34']]);
$odd_hosts = [
  'percent-encoded host' => 'http://%61.public.test/',
  'percent-encoded dot' => 'http://127%2e0%2e0%2e1/',
  'fullwidth letter (IDN mapping)' => "http://\u{FF41}.public.test/",
  'ideographic full stop' => "http://127\u{3002}0\u{3002}0\u{3002}1/",
  'soft hyphen' => "http://a\u{00AD}.public.test/",
  'decimal IPv4' => 'http://2130706433/',
  'hex IPv4' => 'http://0x7f.1/',
  'short IPv4' => 'http://127.1/',
  'IPv4 with trailing dot' => 'http://1.1.1.1./',
  'IPv6 zone id' => 'http://[::1%25lo]/',
  'unbalanced bracket' => 'http://1.1.1.1]/',
  'two trailing dots' => 'http://public.test../',
  'backslash' => 'http://public.test\\@127.0.0.1/',
  'tab in host' => "http://public\t.test/",
  'NUL byte' => "http://a\0b.public.test/",
  'NUL byte in path' => "http://public.test/a\0b",
  'space in path' => 'http://public.test/a b',
];
foreach ($odd_hosts as $label => $url) {
  $assert(is_string($any->check($url)), "rejected: {$label}");
  $assert($any->get($url) === false, "GET returns false: {$label}");
}
$checked = $client->check('HTTPS://Public.Test./a/b?x=%61#frag');
$assert(
  is_array($checked) && $checked['url'] === 'https://public.test:443/a/b?x=%61',
  'URL is rebuilt from the checked parts (lower case, no trailing dot, no fragment)',
);
$assert(SafeHttp::ipInList('0:0:0:0:0:0:0:1', ['::1']), 'ipInList compares the binary form');
$assert(!SafeHttp::ipInList('::2', ['::1', 'junk']), 'ipInList: no match');
$expired = new SafeHttp(['resolver' => static fn(string $_host): array => ['93.184.216.34']]);
$expired->setDeadline(microtime(true) - 1.0);
$assert($expired->get('https://public.test/') === false, 'no request after the deadline');

// --- live checks against a local server -------------------------------------
$port = 18_000 + random_int(0, 999);
$router = (string) tempnam(sys_get_temp_dir(), 'safe_http_router_');
file_put_contents($router, <<<'PHP'
  <?php
  $path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
  if ($path === '/ok') { echo 'ok:' . $_SERVER['REQUEST_METHOD']; return; }
  if ($path === '/to-meta') { header('Location: http://169.254.169.254/latest/meta-data/', true, 302); return; }
  if ($path === '/to-ok') { header('Location: /ok', true, 302); return; }
  if ($path === '/to-ok-307') { header('Location: /ok', true, 307); return; }
  if ($path === '/to-other-307') { header('Location: http://127.0.0.1:' . $_SERVER['SERVER_PORT'] . '/ok', true, 307); return; }
  if ($path === '/to-dot') { header('Location: http://localhost.:' . $_SERVER['SERVER_PORT'] . '/ok', true, 302); return; }
  if ($path === '/multiple-choices') { http_response_code(300); echo 'body'; return; }
  if ($path === '/loop') { header('Location: /loop', true, 302); return; }
  if ($path === '/to-port') { header('Location: http://127.0.0.1:5054/', true, 302); return; }
  if ($path === '/big') { echo str_repeat('x', 300_000); return; }
  http_response_code(404);
  PHP);
$pipes = [];
$proc = proc_open(
  [PHP_BINARY, '-S', "127.0.0.1:{$port}", $router],
  [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']],
  $pipes,
);
if ($proc === false) {
  echo "FAIL could not start the PHP built-in server\n";
  exit(1);
}
for ($i = 0; $i < 50; $i++) {
  $fp = @fsockopen('127.0.0.1', $port);
  if ($fp !== false) {
    fclose($fp);
    break;
  }
  usleep(100_000);
}

$resolver_calls = 0;
$rebinding = static function (string $_host) use (&$resolver_calls): array {
  $resolver_calls++;
  // First answer: the (trusted) test server; any later answer would be internal.
  return $resolver_calls === 1 ? ['127.0.0.1'] : ['10.0.0.1'];
};
$local = new SafeHttp([
  'trusted_ips' => ['127.0.0.1'],
  'allowed_ports' => [80, 443, $port],
  'resolver' => $rebinding,
  'max_bytes' => 100_000,
  'timeout' => 5,
]);
$assert(
  $local->get("http://rebind.test:{$port}/ok") === 'ok:GET',
  'connection is pinned to the checked address (no second lookup)',
);
$assert($resolver_calls === 1, 'resolver was asked exactly once');

$local = new SafeHttp(['trusted_ips' => ['127.0.0.1'], 'allowed_ports' => [80, 443, $port], 'max_bytes' => 100_000]);
$assert($local->get("http://127.0.0.1:{$port}/to-ok") === 'ok:GET', 'redirect to an allowed target is followed');
$assert($local->post("http://127.0.0.1:{$port}/to-ok", 'a=1') === 'ok:GET', '302 after POST continues as GET');
$assert($local->post("http://127.0.0.1:{$port}/to-ok-307", 'a=1') === 'ok:POST', '307 keeps POST');
$assert($local->get("http://127.0.0.1:{$port}/to-meta") === false, 'redirect to metadata address is blocked');
$assert($local->get("http://127.0.0.1:{$port}/to-port") === false, 'redirect to an internal service port is blocked');
$assert($local->get("http://127.0.0.1:{$port}/loop") === false, 'redirect loop stops');
$assert($local->get("http://127.0.0.1:{$port}/big") === false, 'oversized body is rejected');

$assert($local->get("http://127.0.0.1:{$port}/multiple-choices") === false, '3xx without redirect target is an error');

// The name resolves to 127.0.0.2 for the guard (nothing listens there). If
// curl looked the name up itself it would reach the test server on 127.0.0.1.
$pinned = new SafeHttp([
  'trusted_ips' => ['127.0.0.1', '127.0.0.2'],
  'allowed_ports' => [80, 443, $port],
  'resolver' => static fn(string $_host): array => ['127.0.0.2'],
  'timeout' => 3,
]);
$assert($pinned->get("http://localhost.:{$port}/ok") === false, 'trailing dot does not bypass the pin');
$assert($pinned->get("http://LOCALHOST:{$port}/ok") === false, 'upper case does not bypass the pin');
$assert($pinned->get("http://127.0.0.1:{$port}/to-dot") === false, 'redirect to a name with trailing dot stays pinned');

// A request body must not travel to another origin
$named = new SafeHttp([
  'trusted_ips' => ['127.0.0.1'],
  'allowed_ports' => [80, 443, $port],
  'resolver' => static fn(string $_host): array => ['127.0.0.1'],
]);
$assert($named->get("http://a.test:{$port}/to-other-307") === 'ok:GET', '307 to another origin is followed for GET');
$assert(
  $named->post("http://a.test:{$port}/to-other-307", 'a=1') === false,
  '307 to another origin is blocked for POST',
);
$assert($named->post("http://a.test:{$port}/to-ok-307", 'a=1') === 'ok:POST', '307 to the same origin keeps POST');

$strict = new SafeHttp(['allowed_ports' => [80, 443, $port]]);
$assert($strict->get("http://127.0.0.1:{$port}/ok") === false, 'local server is blocked without trusted_ips');

proc_terminate($proc);
proc_close($proc);
@unlink($router);

echo "\n{$checks} checks, {$failures} failures\n";
exit($failures === 0 ? 0 : 1);
