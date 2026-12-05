<?php
// Run with optional validation modules and external commands disabled.
// Stub DNS to exercise the complete diagnostics entry point without network access.
if (!function_exists('gethostbynamel')) {
  function gethostbynamel(string $domain) { return ['192.0.2.1', 'invalid', '192.0.2.1']; }
}
if (!function_exists('dns_get_record')) {
  function dns_get_record(string $domain, int $type) { return [['ipv6' => '2001:db8::1']]; }
}
if (function_exists('filter_var') || function_exists('ctype_digit') || function_exists('exec')) {
  throw new RuntimeException('Run with disable_functions=filter_var,ctype_digit,gethostbynamel,dns_get_record,exec');
}
define('ROOT_DIR', '');
define('CONF_DIR', '/nfqws-routing-test');
require __DIR__ . '/../web/public/routing.php';
$result = routingDiagnostics('YouTube.com');
if ($result['status'] !== 0 || $result['domain'] !== 'youtube.com' || $result['ips'] !== ['192.0.2.1', '2001:db8::1'] || count($result['routes']) !== 2 || $result['rules4']['available'] !== false || $result['routes'][0]['available'] !== false) {
  throw new RuntimeException('Diagnostics failed with optional PHP functions disabled');
}
echo "OK: full diagnostics without ext-filter, ext-ctype or exec; deterministic A/AAAA\n";
