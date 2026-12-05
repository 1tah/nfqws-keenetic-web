<?php
require __DIR__ . '/../web/public/routing.php';

$checks = 0;
function check($condition, string $message): void {
  global $checks;
  $checks++;
  if (!$condition) throw new RuntimeException($message);
}
check(routingDomain(' YouTube.COM. ') === 'youtube.com', 'domain normalization');
foreach (['https://example.com', 'example.com/path', 'example.com;id', 'x$(id).com', '127.0.0.1', '-x.com', 'x..com', 'localhost', str_repeat('a', 64) . '.com'] as $bad) {
  try { routingDomain($bad); throw new RuntimeException('accepted invalid input: ' . $bad); }
  catch (InvalidArgumentException $expected) { $checks++; }
}
check(routingDomain('xn--e1afmkfd.xn--p1ai') !== '', 'punycode');
check(routingValidIps(['192.0.2.1', '2001:db8::1', 'invalid', '192.0.2.1', null, '999.0.0.1']) === ['192.0.2.1', '2001:db8::1'], 'DNS address validation without ext-filter');
check(routingDomainEntry('a.example.com', 'example.com') === true, 'subdomain');
check(routingDomainEntry('badexample.com', 'example.com') === null, 'domain boundary');
check(routingDomainEntry('a.example.com', '^example.com') === null, 'exact domain');
check(routingDomainEntry('example.com', '^example.com') === true, 'exact match');
check(routingDomainEntry('example.com', '!^example.com') === false, 'local exact exclusion');
check(routingDomainEntry('a.example.com', '^!example.com') === null, 'combined flags');
$budget = 10000;
$scan = routingScanEntries(['com', '!example.com'], 'a.example.com', [], false, $budget);
check($scan['matched'] === false && $scan['localExclude'], 'local exclusion overrides positive');
check(routingCidrMatch('192.0.2.127', '192.0.2.0/25'), 'IPv4 CIDR');
check(!routingCidrMatch('192.0.2.128', '192.0.2.0/25'), 'IPv4 CIDR boundary');
check(routingCidrMatch('2001:db8::1', '2001:db8::/32'), 'IPv6 CIDR');
check(!routingCidrMatch('2001:db9::1', '2001:db8::/32'), 'IPv6 nonmatch');
check(routingCidrMatch('2001:db8::1', '::/0'), 'IPv6 default');
check(!routingCidrMatch('192.0.2.1', '::/0'), 'family mismatch');
check(!routingCidrMatch('192.0.2.1', '192.0.2.0/33'), 'invalid CIDR');
check(!routingCidrMatch('192.0.2.1', '192.0.2.0/2x'), 'non-numeric CIDR without ext-ctype');
$budget = 10000;
$scan = routingScanEntries(['192.0.2.0/24'], 'example.com', ['192.0.2.1', '198.51.100.1'], true, $budget);
check($scan['byIp']['192.0.2.1'] === true && $scan['byIp']['198.51.100.1'] === false, 'IP membership is per address');
check($scan['entries'] === 1, 'list entry count');
$budget = 2;
$scan = routingScanEntries(['example.com'], 'example.com', [], false, $budget);
check($scan['matched'] === null && !$scan['complete'], 'read limit is unknown, not no match');

$tempRoot = sys_get_temp_dir() . '/nfqws-routing-' . bin2hex(random_bytes(6));
mkdir($tempRoot . '/lists', 0700, true);
define('ROOT_DIR', '');
define('CONF_DIR', $tempRoot);
file_put_contents($tempRoot . '/lists/test.list', "com\n!example.com\n");
file_put_contents($tempRoot . '/lists/ip.list', "192.0.2.0/24\n2001:db8::/32\n");
try {
  $budget = 100000;
  $scan = routingScanFile($tempRoot . '/lists/test.list', 'a.example.com', [], false, $budget);
  check($scan['matched'] === false && $scan['complete'], 'file local exclusion');
  $scan = routingScanFile($tempRoot . '/lists/ip.list', 'example.com', ['2001:db8::5'], true, $budget);
  check($scan['matched'] === true && count($scan['hits']) === 1, 'IP file');
  $scan = routingScanFile(__FILE__, 'example.com', [], false, $budget);
  check($scan['matched'] === null && !$scan['complete'], 'outside config root rejected');
  $scan = routingScanFile($tempRoot . '/lists/missing.list', 'example.com', [], false, $budget);
  check($scan['matched'] === null, 'missing file unknown');
  if (function_exists('gzencode')) {
    file_put_contents($tempRoot . '/lists/test.list.gz', gzencode("example.com\n"));
    $scan = routingScanFile($tempRoot . '/lists/test.list.gz', 'example.com', [], false, $budget);
    check($scan['matched'] === true, 'gzip list');
  }
  $profiles = routingInspectArguments(['--qnum=300', '--name=TLS', '--filter-tcp=443', '--hostlist-domains=example.com', '--lua-desync=multisplit:pos=1', '--new', '--template=h', '--hostlist-exclude-domains=example.com', '--new', '--import=h', '--filter-udp=443'], 'example.com', [], $budget);
  check(count($profiles) === 3 && $profiles[0]['name'] === 'TLS', 'profile order');
  check($profiles[0]['lists'][0]['matched'] === true && $profiles[0]['lists'][0]['kind'] === 'include', 'inline list');
  check($profiles[1]['template'] && $profiles[1]['lists'][0]['kind'] === 'exclude', 'template does not become an active verdict');
  check(in_array('--import=h', $profiles[2]['filters'], true), 'import retained for transparency');
  $profiles = routingInspectArguments(['--name', 'Separate option', '--hostlist-domains', 'example.com'], 'example.com', [], $budget);
  check($profiles[0]['name'] === 'Separate option' && $profiles[0]['lists'][0]['matched'], 'separate option values');
  $profiles = routingInspectArguments(['--skip', '--new=TLS', '--filter-tcp=443'], 'example.com', [], $budget);
  check(in_array('--skip=', $profiles[0]['filters'], true), 'disabled profiles retained');
  check($profiles[1]['name'] === 'TLS', 'named new profile');
  $profiles = routingInspectArguments(['@/opt/etc/nfqws2/args.conf'], 'example.com', [], $budget);
  check(in_array('--diagnostic-unsupported=external-arguments', $profiles[0]['filters'], true), 'response files marked unknown');
} finally {
  foreach (glob($tempRoot . '/lists/*') as $file) unlink($file);
  rmdir($tempRoot . '/lists'); rmdir($tempRoot);
}
echo "OK: $checks checks\n";
