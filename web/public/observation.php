<?php

// One observer at a time; no packet bodies or arbitrary log lines are returned.
if (!defined('OBSERVATION_DIR')) define('OBSERVATION_DIR', '/tmp/nfqws-web-observe');
if (!defined('OBSERVATION_PIDFILE')) define('OBSERVATION_PIDFILE', '/opt/var/run/nfqws2.pid');
if (!defined('OBSERVATION_SECONDS')) define('OBSERVATION_SECONDS', 20);

function observationPublishActive(array $state): bool
{
  $lock = fopen(OBSERVATION_DIR . '/control.lock', 'c');
  if (!$lock || !flock($lock, LOCK_EX)) return false;
  try {
    $current = observationRead();
    if (!$current || $current['token'] !== $state['token'] || !in_array($current['phase'], ['starting', 'observing'], true)) return false;
    observationWrite(OBSERVATION_DIR . '/state.json', $state);
    return true;
  } finally { flock($lock, LOCK_UN); fclose($lock); }
}

function observationWrite(string $path, array $value): void
{
  $temp = $path . '.' . bin2hex(random_bytes(6));
  if (file_put_contents($temp, json_encode($value, JSON_INVALID_UTF8_SUBSTITUTE), LOCK_EX) === false) throw new RuntimeException('Cannot write observation state');
  chmod($temp, 0600);
  if (!rename($temp, $path)) { @unlink($temp); throw new RuntimeException('Cannot publish observation state'); }
}

function observationRead(): ?array
{
  $text = @file_get_contents(OBSERVATION_DIR . '/state.json');
  return $text === false ? null : json_decode($text, true);
}

function observationDone(?array $state): bool
{
  return !$state || in_array($state['phase'], ['finished', 'error', 'recovery_failed'], true);
}

function observationExpireUnclaimed(): void
{
  $state = observationRead();
  if (!$state || $state['phase'] !== 'starting' || !empty($state['workerClaimed']) || time() - $state['startedAt'] < 10) return;
  $lock = @fopen(OBSERVATION_DIR . '/control.lock', 'c');
  if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) return;
  try {
    $current = observationRead();
    if ($current && $current['token'] === $state['token'] && $current['phase'] === 'starting' && empty($current['workerClaimed'])) {
      $current['phase'] = 'error'; $current['reason'] = 'worker_error'; $current['restored'] = true;
      $current['errorMessage'] = 'Background php-cgi did not start; nfqws2 was not changed';
      observationWrite(OBSERVATION_DIR . '/state.json', $current);
    }
  } finally { flock($lock, LOCK_UN); fclose($lock); }
}

function observationClaim(string $token): ?array
{
  $lock = @fopen(OBSERVATION_DIR . '/control.lock', 'c');
  if (!$lock || !flock($lock, LOCK_EX)) return null;
  try {
    $state = observationRead();
    if (!$state || $state['token'] !== $token || $state['phase'] !== 'starting' || !empty($state['workerClaimed'])) return null;
    $state['workerClaimed'] = true;
    observationWrite(OBSERVATION_DIR . '/state.json', $state);
    return $state;
  } finally { flock($lock, LOCK_UN); fclose($lock); }
}

function observationIdentity(int $pid): ?array
{
  if ($pid < 1) return null;
  $stat = @file_get_contents('/proc/' . $pid . '/stat');
  $raw = @file_get_contents('/proc/' . $pid . '/cmdline', false, null, 0, 131073);
  if (!$stat || !$raw || strlen($raw) > 131072) return null;
  $fields = preg_split('/\s+/', trim(substr($stat, strrpos($stat, ')') + 1)));
  if (!isset($fields[19])) return null;
  return ['pid' => $pid, 'start' => $fields[19], 'argv' => explode("\0", rtrim($raw, "\0")), 'exe' => @readlink('/proc/' . $pid . '/exe'), 'cwd' => @readlink('/proc/' . $pid . '/cwd') ?: '/'];
}

function observationSame(?array $identity): bool
{
  if (!$identity) return false;
  $current = observationIdentity($identity['pid']);
  return $current && $current['start'] === $identity['start'] && $current['exe'] === $identity['exe'] && $current['argv'] === $identity['argv'];
}

function observationArg(array $argv, string $option): ?string
{
  foreach ($argv as $i => $arg) {
    if (str_starts_with($arg, $option . '=')) return substr($arg, strlen($option) + 1);
    if ($arg === $option) return isset($argv[$i + 1]) && !str_starts_with($argv[$i + 1], '--') ? $argv[$i + 1] : '';
  }
  return null;
}

function observationTemporaryArgs(array $argv, string $log): array
{
  $out = [];
  foreach ($argv as $i => $arg) {
    if ($i === 0) { $out[] = $arg; continue; }
    if ($arg === '--daemon') continue;
    if ($arg === '--debug') {
      // getopt accepts an optional argument after a space.
      if (isset($argv[$i + 1]) && !str_starts_with($argv[$i + 1], '--')) $skip = $i + 1;
      continue;
    }
    if (isset($skip) && $i === $skip) continue;
    if (str_starts_with($arg, '--debug=')) continue;
    $out[] = $arg;
  }
  $out[] = '--debug=@' . $log;
  return $out;
}

function observationExecutable(string $name): ?string
{
  foreach (['/opt/bin', '/opt/sbin', '/opt/usr/bin', '/opt/usr/sbin', '/usr/bin', '/usr/sbin', '/bin', '/sbin'] as $dir) {
    $path = $dir . '/' . $name;
    if (is_file($path) && is_executable($path)) return $path;
  }
  return null;
}

function observationTools(): array
{
  // CGI PATH can differ from an interactive Entware shell. Resolve each
  // executable without relying on shell-specific `command -v` behaviour.
  $tools = [];
  foreach (['nohup', 'env', 'sh', 'sleep'] as $name) {
    $path = observationExecutable($name);
    if ($path !== null) $tools[$name] = $path;
  }
  return $tools;
}

function observationCapabilities(): array
{
  if (PHP_OS_FAMILY !== 'Linux' || ROOT_DIR !== '/opt' || !function_exists('exec') || !function_exists('proc_open')) return ['available' => false, 'reason' => 'platform'];
  $status = @file_get_contents('/proc/self/status');
  if (!$status || !preg_match('/^Uid:\s+\d+\s+0\s/m', $status)) return ['available' => false, 'reason' => 'root_required'];
  $instances = routingActiveArguments();
  if (count($instances) !== 1) return ['available' => false, 'reason' => 'one_process_required'];
  $identity = observationIdentity((int)$instances[0]['pid']);
  if (!$identity || !is_dir($identity['cwd']) || $identity['exe'] !== realpath('/opt/usr/bin/nfqws2') || !in_array('--daemon', $identity['argv'], true)
    || observationArg($identity['argv'], '--pidfile') !== '/opt/var/run/nfqws2.pid'
    || trim((string)@file_get_contents(OBSERVATION_PIDFILE)) !== (string)$identity['pid']
    || count(array_filter($identity['argv'], fn($arg) => str_starts_with($arg, '@'))) > 0) return ['available' => false, 'reason' => 'unsupported_launch'];
  $tools = observationTools();
  if (count($tools) !== 4 || !is_executable('/opt/bin/php-cgi')) return ['available' => false, 'reason' => 'tools'];
  $debug = observationArg($identity['argv'], '--debug');
  $existing = null;
  if ($debug && $debug[0] === '@') {
    $path = realpath(substr($debug, 1));
    if (!$path || !str_starts_with($path, '/opt/var/log/') || !preg_match('/^nfqws[^\/]*\.log$/D', basename($path)) || !is_readable($path)) return ['available' => false, 'reason' => 'unsupported_log'];
    $existing = $path;
  }
  return ['available' => true, 'mode' => $existing ? 'existing' : 'temporary', 'identity' => $identity, 'existingLog' => $existing, 'tools' => $tools];
}

function observationPublic(?array $state, string $owner): array
{
  $cap = observationCapabilities();
  if ($state && !observationDone($state)) $cap = ['available' => true, 'mode' => $state['mode']];
  unset($cap['identity'], $cap['existingLog'], $cap['tools']);
  $reply = ['status' => 0, 'capability' => $cap, 'clientIp' => $_SERVER['REMOTE_ADDR'] ?? '', 'observation' => null];
  if (!$state) return $reply;
  if (!hash_equals($state['owner'], $owner)) {
    $reply['busy'] = !observationDone($state);
    return $reply;
  }
  $reply['observation'] = array_intersect_key($state, array_flip(['phase', 'mode', 'domain', 'ip', 'client', 'preset', 'startedAt', 'endsAt', 'reason', 'result', 'restored', 'errorMessage']));
  return $reply;
}

function observationEnsureDirectory(): void
{
  if (is_link(OBSERVATION_DIR)) throw new RuntimeException('Unsafe observation directory');
  if (!is_dir(OBSERVATION_DIR) && !mkdir(OBSERVATION_DIR, 0711)) throw new RuntimeException('Cannot create observation directory');
  if (fileowner(OBSERVATION_DIR) !== 0 || !chmod(OBSERVATION_DIR, 0711)) throw new RuntimeException('Unsafe observation directory owner');
}

function observationStart(string $domain, string $ip, string $client, string $preset, string $owner): array
{
  $domain = routingDomain($domain);
  if (@inet_pton($ip) === false || ($client !== '' && @inet_pton($client) === false) || !in_array($preset, ['https', 'quic'], true)) throw new InvalidArgumentException('Invalid observation destination or client');
  $ip = inet_ntop(inet_pton($ip));
  if ($client !== '') $client = inet_ntop(inet_pton($client));
  $cap = observationCapabilities();
  if (!$cap['available']) throw new RuntimeException('Observation unavailable: ' . $cap['reason']);
  if ($cap['mode'] === 'temporary' && !observationQueueBypassVerified(observationArg($cap['identity']['argv'], '--qnum') ?? '')) throw new RuntimeException('NFQUEUE queue-bypass could not be verified; temporary restart refused');
  observationEnsureDirectory();
  $lock = fopen(OBSERVATION_DIR . '/control.lock', 'c');
  if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) throw new RuntimeException('Observer is busy');
  try {
    $previous = observationRead();
    if (!observationDone($previous) || ($previous['phase'] ?? '') === 'recovery_failed') throw new RuntimeException('Stop or recover the previous observation first');
    $token = bin2hex(random_bytes(24));
    foreach (['observation.php', 'observation-worker.php', 'routing.php'] as $name) {
      if (!copy(__DIR__ . '/' . $name, OBSERVATION_DIR . '/' . $name)) throw new RuntimeException('Cannot prepare observer worker');
      chmod(OBSERVATION_DIR . '/' . $name, 0600);
    }
    @unlink(OBSERVATION_DIR . '/stop');
    $state = ['token' => $token, 'owner' => $owner, 'phase' => 'starting', 'mode' => $cap['mode'], 'original' => $cap['identity'], 'domain' => $domain, 'ip' => $ip, 'client' => $client, 'preset' => $preset,
      'log' => $cap['existingLog'] ?? OBSERVATION_DIR . '/trace-' . $token . '.log', 'startedAt' => time(), 'endsAt' => null, 'result' => observationEmptyResult(), 'restored' => false];
    if ($state['mode'] === 'existing') {
      $stat = stat($state['log']);
      $state['logOffset'] = $stat['size']; $state['logInode'] = $stat['ino'];
    }
    observationWrite(OBSERVATION_DIR . '/state.json', $state);
    $runner = escapeshellarg($cap['tools']['env']) . ' -i PATH=/opt/sbin:/opt/bin:/opt/usr/sbin:/opt/usr/bin:/usr/sbin:/usr/bin:/sbin:/bin REDIRECT_STATUS=1 NFQWS_OBSERVE_TOKEN=' . escapeshellarg($token)
      . ' /opt/bin/php-cgi -d memory_limit=32M -q -f ' . escapeshellarg(OBSERVATION_DIR . '/observation-worker.php');
    // The independent watchdog survives closure of the browser and failure of the worker.
    // Pass RECOVER after env -i so it is retained by the CGI worker.
    $guard = escapeshellarg($cap['tools']['sleep']) . ' 40; ' . str_replace(' REDIRECT_STATUS=1', ' REDIRECT_STATUS=1 NFQWS_OBSERVE_RECOVER=1', $runner);
    exec(escapeshellarg($cap['tools']['nohup']) . ' ' . escapeshellarg($cap['tools']['sh']) . ' -c ' . escapeshellarg($guard) . ' >/dev/null 2>&1 </dev/null &');
    exec(escapeshellarg($cap['tools']['nohup']) . ' ' . $runner . ' >/dev/null 2>&1 </dev/null &');
    return observationPublic($state, $owner);
  } finally { flock($lock, LOCK_UN); fclose($lock); }
}

function observationRulesBypass(array $lines, string $queue): array
{
  $found = false;
  foreach ($lines as $line) {
    if (!str_contains($line, '-j NFQUEUE')) continue;
    if (str_contains($line, '--queue-balance')) return ['found' => $found, 'safe' => false];
    $number = preg_match('/--queue-num\s+(\d+)(?:\s|$)/', $line, $m) ? $m[1] : '0';
    if ($number !== $queue) continue;
    $found = true;
    if (!str_contains($line, '--queue-bypass')) return ['found' => true, 'safe' => false];
  }
  return ['found' => $found, 'safe' => true];
}

function observationQueueBypassVerified(string $queue): bool
{
  if (!preg_match('/^\d{1,5}$/D', $queue)) return false;
  $found = false;
  foreach (['iptables', 'ip6tables'] as $command) {
    $executable = observationExecutable($command);
    if ($executable === null) { if ($command === 'iptables') return false; continue; }
    foreach (['mangle', 'raw', 'nat', 'filter'] as $table) {
      $lines = []; exec(escapeshellarg($executable) . ' -t ' . $table . ' -S 2>/dev/null', $lines, $code);
      if ($command === 'iptables' && $table === 'mangle' && $code !== 0) return false;
      $check = observationRulesBypass($lines, $queue);
      if (!$check['safe']) return false;
      $found = $found || $check['found'];
    }
  }
  return $found;
}

function observationStop(string $owner): array
{
  $state = observationRead();
  if ($state && !hash_equals($state['owner'], $owner)) throw new RuntimeException('Observation belongs to another session');
  if ($state && !observationDone($state)) file_put_contents(OBSERVATION_DIR . '/stop', 'stop', LOCK_EX);
  return observationPublic($state, $owner);
}

function observationEmptyResult(): array
{
  return ['packets' => 0, 'hostnamePackets' => 0, 'profiles' => [], 'actions' => [], 'verdicts' => ['pass' => 0, 'modified' => 0, 'drop' => 0], 'events' => [], 'errors' => 0];
}

function observationParser(): array
{
  return ['packet' => null, 'flows' => [], 'result' => observationEmptyResult()];
}

function observationParseLine(array &$parser, string $line, array $target): void
{
  if (strlen($line) > 4096) return;
  if (preg_match('/^packet: id=(\d+) len=\d+ mark=[0-9A-Fa-f]+ ifin=([^()]*)\(\d+\) ifout=([^()]*)\(\d+\)/', $line, $m)) {
    $parser['packet'] = ['id' => $m[1], 'ifin' => $m[2], 'ifout' => $m[3], 'host' => '', 'profile' => null, 'actions' => [], 'error' => false];
    return;
  }
  if (!$parser['packet']) return;
  $packet =& $parser['packet'];
  if (preg_match('/^IP[46]: (\S+) => (\S+) proto=(tcp|udp) .*sport=(\d+) dport=(\d+)/', $line, $m)) {
    if (!isset($packet['src'])) { $packet['src'] = $m[1]; $packet['dst'] = $m[2]; $packet['transport'] = $m[3]; $packet['sport'] = (int)$m[4]; $packet['dport'] = (int)$m[5]; }
  } elseif (preg_match('/^hostname: ([a-zA-Z0-9._-]+)\s*$/D', $line, $m) || preg_match('/^desync profile search .* hostname=\x27([a-zA-Z0-9._-]+)\x27/', $line, $m)) {
    $packet['host'] = strtolower($m[1]);
  } elseif (preg_match('/^(?:desync profile|using cached desync profile|using desync profile) (\d+) \(/', $line, $m)) {
    $packet['profile'] = (int)$m[1];
  } elseif (preg_match('/^\* lua \x27([a-zA-Z0-9_.-]{1,160})\x27 : desync\s*$/D', $line, $m)) {
    if (count($packet['actions']) < 16) $packet['actions'][] = $m[1];
  } elseif (str_contains($line, 'desync ERROR') || str_contains($line, 'desync function') && str_contains($line, 'does not exist')) {
    $packet['error'] = true;
  } elseif (preg_match('/^packet: id=(\d+) (pass unmodified|pass modified|drop)/', $line, $m)) {
    if ($packet['id'] === $m[1]) observationFinishPacket($parser, $target, $m[2] === 'pass unmodified' ? 'pass' : ($m[2] === 'drop' ? 'drop' : 'modified'));
    $parser['packet'] = null;
  }
}

function observationFinishPacket(array &$parser, array $target, string $verdict): void
{
  $p = $parser['packet'];
  if (!isset($p['src']) || $p['transport'] !== ($target['preset'] === 'https' ? 'tcp' : 'udp')) return;
  $out = $p['dst'] === $target['ip'] && $p['dport'] === 443 && ($target['client'] === '' || $target['client'] === $p['src']);
  $in = $p['src'] === $target['ip'] && $p['sport'] === 443 && ($target['client'] === '' || $target['client'] === $p['dst']);
  if (!$out && !$in) return;
  $flow = $p['transport'] . ':' . ($out ? $p['src'] . ':' . $p['sport'] . '>' . $p['dst'] : $p['dst'] . ':' . $p['dport'] . '>' . $p['src']);
  $hostname = $p['host'] !== '' ? $p['host'] : ($parser['flows'][$flow] ?? '');
  if ($p['host'] !== '') {
    if (count($parser['flows']) >= 128 && !isset($parser['flows'][$flow])) array_shift($parser['flows']);
    $parser['flows'][$flow] = $hostname;
  }
  $confirmed = $hostname === $target['domain'] || str_ends_with($hostname, '.' . $target['domain']);
  $r =& $parser['result'];
  $r['packets']++; if ($confirmed) $r['hostnamePackets']++;
  if ($p['profile'] !== null) $r['profiles'][(string)$p['profile']] = ($r['profiles'][(string)$p['profile']] ?? 0) + 1;
  foreach (array_unique($p['actions']) as $action) if (count($r['actions']) < 64 || isset($r['actions'][$action])) $r['actions'][$action] = ($r['actions'][$action] ?? 0) + 1;
  $r['verdicts'][$verdict]++; if ($p['error']) $r['errors']++;
  $r['events'][] = ['at' => time(), 'direction' => $out ? 'out' : 'in', 'client' => $out ? $p['src'] : $p['dst'], 'hostnameConfirmed' => $confirmed, 'profile' => $p['profile'], 'actions' => array_values(array_unique($p['actions'])), 'verdict' => $verdict, 'interface' => $out ? $p['ifout'] : $p['ifin']];
  if (count($r['events']) > 30) array_shift($r['events']);
}

function observationSignal(array $identity): bool
{
  if (!observationSame($identity)) return true;
  exec('kill -TERM ' . (int)$identity['pid'] . ' 2>/dev/null', $out, $code);
  for ($i = 0; $i < 40 && observationSame($identity); $i++) usleep(100000);
  return !observationSame($identity);
}

function observationSpawn(array $argv, string $cwd)
{
  $pipes = [];
  $process = proc_open($argv, [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'a'], 2 => ['file', '/dev/null', 'a']], $pipes, $cwd);
  if (!is_resource($process)) throw new RuntimeException('Cannot launch nfqws2');
  return $process;
}

function observationRestore(array &$state, string $reason): void
{
  $lock = fopen(OBSERVATION_DIR . '/control.lock', 'c');
  if (!$lock || !flock($lock, LOCK_EX)) return;
  try {
    $latest = observationRead();
    if (!$latest || $latest['token'] !== $state['token'] || observationDone($latest) && $latest['phase'] !== 'recovery_failed') return;
    $state = $latest;
    $state['phase'] = 'restoring'; observationWrite(OBSERVATION_DIR . '/state.json', $state);
    $restored = $state['mode'] === 'existing' || observationSame($state['original']);
    if (!$restored) {
      $current = routingActiveArguments();
      $ours = null; $external = false;
      foreach ($current as $instance) {
        $identity = observationIdentity((int)$instance['pid']);
        if ($identity && observationArg($identity['argv'], '--qnum') !== observationArg($state['original']['argv'], '--qnum')) continue;
        if ($identity && observationArg($identity['argv'], '--debug') === '@' . $state['log']) $ours = $identity;
        else $external = true;
      }
      {
        clearstatcache(true, OBSERVATION_PIDFILE);
        $externallyStopped = !is_file(OBSERVATION_PIDFILE) && isset($state['temporary']);
        $stopped = !$ours || observationSignal($ours);
        if (!$stopped && observationSame($ours)) {
          exec('kill -KILL ' . (int)$ours['pid'] . ' 2>/dev/null');
          for ($i = 0; $i < 10 && observationSame($ours); $i++) usleep(100000);
          $stopped = !observationSame($ours);
        }
        if (!$stopped) throw new RuntimeException('Cannot stop diagnostic process; restart nfqws2 manually');
        if ($external) { $restored = true; $reason = 'external_restart'; }
        elseif ($externallyStopped) { $restored = true; $reason = 'external_stop'; }
        else {
        $process = observationSpawn($state['original']['argv'], $state['original']['cwd']);
        for ($i = 0; $i < 50; $i++) {
          foreach (routingActiveArguments() as $instance) {
            $identity = observationIdentity((int)$instance['pid']);
            if ($identity && $identity['argv'] === $state['original']['argv'] && trim((string)@file_get_contents(OBSERVATION_PIDFILE)) === (string)$identity['pid']) { $restored = true; break 2; }
          }
          usleep(100000);
        }
        $info = proc_get_status($process);
        if (!$info['running']) proc_close($process);
        }
      }
    }
    if ($state['mode'] === 'temporary') @unlink($state['log']);
    $state['restored'] = $restored;
    $state['phase'] = $restored ? 'finished' : 'recovery_failed';
    $state['reason'] = $reason;
    observationWrite(OBSERVATION_DIR . '/state.json', $state);
  } catch (Throwable $e) {
    $state['phase'] = 'recovery_failed'; $state['restored'] = false; $state['errorMessage'] = substr($e->getMessage(), 0, 250);
    observationWrite(OBSERVATION_DIR . '/state.json', $state);
  } finally { flock($lock, LOCK_UN); fclose($lock); }
}

function observationRun(array $state): void
{
  $process = null;
  $reason = 'completed';
  try {
    if ($state['mode'] === 'temporary') {
      $latest = observationRead();
      if (!$latest || $latest['token'] !== $state['token'] || $latest['phase'] !== 'starting') return;
      if (!observationSame($state['original'])) throw new RuntimeException('Process changed before observation');
      if (!observationSignal($state['original'])) throw new RuntimeException('Cannot stop original process');
      file_put_contents($state['log'], ''); chmod($state['log'], 0600);
      $process = observationSpawn(observationTemporaryArgs($state['original']['argv'], $state['log']), $state['original']['cwd']);
      for ($i = 0; $i < 50; $i++) {
        $info = proc_get_status($process);
        $identity = observationIdentity((int)$info['pid']);
        if ($identity && observationArg($identity['argv'], '--debug') === '@' . $state['log'] && trim((string)@file_get_contents(OBSERVATION_PIDFILE)) === (string)$identity['pid']) { $state['temporary'] = $identity; break; }
        clearstatcache(true, $state['log']);
        if (@filesize($state['log']) > 1048576) throw new RuntimeException('Diagnostic log startup limit reached');
        if (!$info['running']) throw new RuntimeException('Diagnostic process exited');
        usleep(100000);
      }
      if (!isset($state['temporary'])) throw new RuntimeException('Diagnostic process did not become ready');
    }
    $handle = @fopen($state['log'], 'rb');
    if (!$handle) throw new RuntimeException('Diagnostic log unavailable');
    $offset = $state['logOffset'] ?? 0;
    fseek($handle, $offset);
    $state['phase'] = 'observing'; $state['startedAt'] = time(); $state['endsAt'] = time() + OBSERVATION_SECONDS;
    if (!observationPublishActive($state)) return;
    $parser = observationParser(); $buffer = ''; $bytes = 0;
    while (time() < $state['endsAt']) {
      if (is_file(OBSERVATION_DIR . '/stop')) { $reason = 'stopped'; break; }
      $latest = observationRead();
      if (!$latest || $latest['token'] !== $state['token'] || $latest['phase'] !== 'observing') return;
      if (!observationSame($state['temporary'] ?? $state['original'])) { $reason = 'process_changed'; break; }
      clearstatcache(true, $state['log']); $stat = @stat($state['log']);
      if (!$stat || $stat['size'] < $offset || isset($state['logInode']) && $stat['ino'] !== $state['logInode']) { $reason = 'log_changed'; break; }
      if ($stat['size'] - ($state['logOffset'] ?? 0) > 1048576 || $bytes > 1048576) { $reason = 'size_limit'; break; }
      fseek($handle, $offset);
      $chunk = fread($handle, 65536);
      if ($chunk !== false && $chunk !== '') {
        $bytes += strlen($chunk); $offset += strlen($chunk); $buffer .= $chunk;
        while (($newline = strpos($buffer, "\n")) !== false) {
          $line = substr($buffer, 0, $newline); $buffer = substr($buffer, $newline + 1);
          observationParseLine($parser, $line, $state);
        }
        if (strlen($buffer) > 8192) $buffer = '';
        $state['result'] = $parser['result']; if (!observationPublishActive($state)) return;
      }
      usleep(100000);
    }
    fclose($handle);
  } catch (Throwable $e) { $reason = 'worker_error'; $state['errorMessage'] = substr($e->getMessage(), 0, 250); observationPublishActive($state); }
  finally {
    observationRestore($state, $reason);
    if (is_resource($process)) { $info = proc_get_status($process); if (!$info['running']) proc_close($process); }
  }
}
