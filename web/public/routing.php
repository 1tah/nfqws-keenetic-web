<?php

// Read-only diagnostics. Loaded by index.php; this file is not an API entry point.
function routingDomain(string $value): string
{
  $domain = strtolower(rtrim(trim($value), '.'));
  if (strlen($domain) > 253 || !preg_match('/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/D', $domain)
    || @inet_pton($domain) !== false) {
    throw new InvalidArgumentException('domain');
  }
  return $domain;
}

function routingDomainEntry(string $domain, string $entry): ?bool
{
  $entry = strtolower(trim($entry));
  if ($entry === '' || $entry[0] === '#') return null;
  $prefix = strspn($entry, '!^');
  $flags = substr($entry, 0, $prefix);
  $name = substr($entry, $prefix);
  if ($name === '') return null;
  $matches = $domain === $name || (!str_contains($flags, '^') && str_ends_with($domain, '.' . $name));
  return $matches ? !str_contains($flags, '!') : null;
}

function routingCidrMatch(string $ip, string $cidr): bool
{
  $parts = explode('/', trim($cidr));
  if (count($parts) > 2) return false;
  $address = @inet_pton($ip);
  $network = @inet_pton($parts[0]);
  if ($address === false || $network === false || strlen($address) !== strlen($network)) return false;
  $bits = $parts[1] ?? (string)(strlen($address) * 8);
  if (!preg_match('/^[0-9]+$/D', $bits) || (int)$bits > strlen($address) * 8) return false;
  $bits = (int)$bits;
  $bytes = intdiv($bits, 8);
  if (substr($address, 0, $bytes) !== substr($network, 0, $bytes)) return false;
  $rest = $bits % 8;
  return $rest === 0 || ((ord($address[$bytes]) ^ ord($network[$bytes])) & (255 << (8 - $rest))) === 0;
}

function routingScanEntries(iterable $entries, string $domain, array $ips, bool $isIp, int &$budget): array
{
  $hits = [];
  $positive = false;
  $negative = false;
  $complete = true;
  $entriesCount = 0;
  $byIp = array_fill_keys($ips, false);
  foreach ($entries as $entry) {
    $budget -= strlen($entry) + 1;
    if ($budget < 0 || strlen($entry) > 2048) { $complete = false; break; }
    $entry = trim($entry);
    if ($entry === '' || $entry[0] === '#') continue;
    $entriesCount++;
    if ($isIp) {
      foreach ($ips as $ip) {
        if (routingCidrMatch($ip, $entry)) {
          $positive = true;
          $byIp[$ip] = true;
          if (count($hits) < 8) $hits[] = $ip . ' ∈ ' . $entry;
        }
      }
    } else {
      $match = routingDomainEntry($domain, $entry);
      if ($match !== null) {
        if ($match) $positive = true; else $negative = true;
        if (count($hits) < 8) $hits[] = $entry;
      }
    }
  }
  return ['matched' => $complete ? ($positive && !$negative) : null, 'localExclude' => $negative, 'complete' => $complete, 'hits' => $hits, 'entries' => $entriesCount,
    'byIp' => $isIp ? array_map(fn($matched) => $complete ? $matched : null, $byIp) : null];
}

function routingScanFile(string $path, string $domain, array $ips, bool $isIp, int &$budget): array
{
  // Only daemon-referenced lists inside its configuration tree may be read.
  $root = realpath(ROOT_DIR . CONF_DIR);
  $resolved = realpath($path);
  if ($root === false || $resolved === false || !str_starts_with($resolved, $root . DIRECTORY_SEPARATOR) || !is_file($resolved)) {
    return ['matched' => null, 'localExclude' => false, 'complete' => false, 'hits' => [], 'error' => 'unavailable'];
  }
  if (str_ends_with($resolved, '.gz') && !function_exists('gzopen')) {
    return ['matched' => null, 'localExclude' => false, 'complete' => false, 'hits' => [], 'error' => 'gzip_unavailable'];
  }
  $gzip = str_ends_with($resolved, '.gz');
  $handle = $gzip ? @gzopen($resolved, 'rb') : @fopen($resolved, 'rb');
  if (!$handle) return ['matched' => null, 'localExclude' => false, 'complete' => false, 'hits' => [], 'error' => 'unreadable'];
  try {
    $lines = (function () use ($handle, $gzip) {
      while (($line = $gzip ? gzgets($handle, 2050) : fgets($handle, 2050)) !== false) yield $line;
    })();
    $result = routingScanEntries($lines, $domain, $ips, $isIp, $budget);
    if ($gzip ? !gzeof($handle) : !feof($handle)) {
      $result['matched'] = null;
      $result['complete'] = false;
    }
    return $result;
  } finally {
    if ($gzip) gzclose($handle); else fclose($handle);
  }
}

function routingActiveArguments(): array
{
  $instances = [];
  foreach (glob('/proc/[0-9]*/comm') ?: [] as $file) {
    if (trim((string)@file_get_contents($file)) !== 'nfqws2') continue;
    $raw = @file_get_contents(dirname($file) . '/cmdline', false, null, 0, 131073);
    if (!$raw || strlen($raw) > 131072) continue;
    $args = explode("\0", rtrim($raw, "\0"));
    array_shift($args);
    $instances[] = ['pid' => basename(dirname($file)), 'args' => $args];
    if (count($instances) >= 4) break;
  }
  return $instances;
}

function routingInspectArguments(array $args, string $domain, array $ips, int &$budget): array
{
  $listOptions = ['hostlist', 'hostlist-exclude', 'hostlist-auto', 'ipset', 'ipset-exclude'];
  $inlineOptions = ['hostlist-domains', 'hostlist-exclude-domains', 'ipset-ip', 'ipset-exclude-ip'];
  $profiles = [];
  $profile = ['number' => 1, 'name' => '', 'template' => false, 'filters' => [], 'actions' => [], 'lists' => []];
  if (count($args) === 1 && str_starts_with($args[0], '@')) {
    $profile['filters'][] = '--diagnostic-unsupported=external-arguments';
    return [$profile];
  }
  $count = count($args);
  for ($i = 0; $i < $count; $i++) {
    $arg = $args[$i];
    if ($arg === '--new' || str_starts_with($arg, '--new=')) {
      $profiles[] = $profile;
      $profile = ['number' => count($profiles) + 1, 'name' => str_starts_with($arg, '--new=') ? substr($arg, 6, 160) : '', 'template' => false, 'filters' => [], 'actions' => [], 'lists' => []];
      continue;
    }
    if (!preg_match('/^--([a-z0-9-]+)(?:=(.*))?$/s', $arg, $m)) continue;
    $key = $m[1];
    $value = $m[2] ?? null;
    if ($value === null && isset($args[$i + 1]) && !str_starts_with($args[$i + 1], '--')) $value = $args[++$i];
    $value = $value ?? '';
    if ($key === 'name') $profile['name'] = substr($value, 0, 160);
    if ($key === 'template') { $profile['template'] = true; $profile['name'] = substr($value, 0, 160); }
    if (str_starts_with($key, 'filter-') || in_array($key, ['import', 'skip', 'server', 'payload', 'in-range', 'out-range'], true)) {
      $profile['filters'][] = '--' . $key . '=' . substr($value, 0, 512);
      if (strlen($value) > 512) $profile['filters'][] = '--diagnostic-unsupported=truncated-filter';
    }
    if ($key === 'lua-desync') $profile['actions'][] = substr($value, 0, 512);
    if (in_array($key, $listOptions, true) || in_array($key, $inlineOptions, true)) {
      $isIp = str_starts_with($key, 'ipset');
      $inline = in_array($key, $inlineOptions, true);
      $result = $inline
        ? routingScanEntries(explode(',', $value), $domain, $ips, $isIp, $budget)
        : routingScanFile($value, $domain, $ips, $isIp, $budget);
      $profile['lists'][] = array_merge(['option' => $key, 'source' => $inline ? substr($value, 0, 512) : $value, 'kind' => str_contains($key, 'exclude') ? 'exclude' : ($key === 'hostlist-auto' ? 'auto' : 'include')], $result);
    }
    if (count($profiles) >= 63) break;
  }
  $profiles[] = $profile;
  return $profiles;
}

function routingCommand(array $arguments): array
{
  if (!function_exists('exec')) return ['available' => false, 'lines' => []];
  // All commands are fixed read-only iproute queries. Domain never reaches a shell.
  $output = [];
  $code = 1;
  exec('ip ' . implode(' ', array_map('escapeshellarg', $arguments)) . ' 2>/dev/null', $output, $code);
  return ['available' => $code === 0, 'lines' => array_slice($output, 0, 80)];
}

function routingDiagnostics(string $input): array
{
  $domain = routingDomain($input);
  $ips = @gethostbynamel($domain) ?: [];
  if (function_exists('dns_get_record')) {
    foreach (@dns_get_record($domain, DNS_AAAA) ?: [] as $record) {
      if (isset($record['ipv6'])) $ips[] = $record['ipv6'];
    }
  }
  $ips = routingValidIps($ips);
  $budget = 8 * 1024 * 1024;
  $instances = [];
  foreach (routingActiveArguments() as $instance) {
    $instances[] = ['pid' => $instance['pid'], 'profiles' => routingInspectArguments($instance['args'], $domain, $ips, $budget)];
  }
  $routes = [];
  foreach ($ips as $ip) {
    $query = routingCommand([str_contains($ip, ':') ? '-6' : '-4', 'route', 'get', $ip]);
    $text = implode(' ', $query['lines']);
    preg_match('/\bdev\s+(\S+)/', $text, $dev);
    preg_match('/\bvia\s+(\S+)/', $text, $via);
    $routes[] = ['ip' => $ip, 'interface' => $dev[1] ?? null, 'gateway' => $via[1] ?? null, 'available' => $query['available'], 'raw' => $query['lines']];
  }
  return ['status' => 0, 'domain' => $domain, 'checkedAt' => gmdate('c'), 'scope' => 'router-unmarked', 'ips' => $ips, 'instances' => $instances, 'routes' => $routes, 'rules4' => routingCommand(['-4', 'rule', 'show']), 'rules6' => routingCommand(['-6', 'rule', 'show']), 'limited' => $budget < 0];
}

function routingValidIps(array $ips): array
{
  // Entware packages ext-filter and ext-ctype separately; require neither.
  return array_slice(array_values(array_unique(array_filter($ips, fn($ip) => is_string($ip) && @inet_pton($ip) !== false))), 0, 8);
}
