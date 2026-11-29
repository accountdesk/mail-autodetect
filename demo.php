<?php

// Command line only: every run starts DNS lookups, HTTP requests and TCP probes.
if (PHP_SAPI !== 'cli') {
  http_response_code(404);
  exit;
}

require_once __DIR__ . '/src/SafeHttp.php';
require_once __DIR__ . '/src/AutoDetector.php';

use MailAutodetect\AutoDetector;

$a = new AutoDetector();

// Test autoDetect
$url = "outlook.com";
$start = microtime(true);
print_r($a->autoDetect($url));
echo "$url:" . (microtime(true) - $start) . " \n";
$url = "gmx.de";
$start = microtime(true);
print_r($a->autoDetect($url));
echo "$url:" . (microtime(true) - $start) . " \n";
$url = "stud.uni-goettingen.de";
$start = microtime(true);
print_r($a->autoDetect($url));
echo "$url:" . (microtime(true) - $start) . " \n";
