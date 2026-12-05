<?php
// Linux integration tests with an inert fake executable named nfqws2.
if (PHP_OS_FAMILY !== 'Linux') exit("Linux required\n");
define('ROOT_DIR', '/opt');
define('CONF_DIR', '/etc/nfqws2');
define('OBSERVATION_DIR', sys_get_temp_dir() . '/nfqws-observe-test-' . bin2hex(random_bytes(6)));
define('OBSERVATION_PIDFILE', OBSERVATION_DIR . '/nfqws2.pid');
define('OBSERVATION_SECONDS', 1);
require __DIR__ . '/../web/public/routing.php';
require __DIR__ . '/../web/public/observation.php';
mkdir(OBSERVATION_DIR, 0700);
$binary = realpath($argv[1]);
if (!$binary || basename($binary) !== 'nfqws2') throw new RuntimeException('Pass compiled fake nfqws2 binary');
$checks = 0;
function verify($condition, $message) { global $checks; $checks++; if (!$condition) throw new RuntimeException($message . ': ' . json_encode(observationRead())); }
function waitFor(callable $condition) { for ($i = 0; $i < 70; $i++) { if ($value = $condition()) return $value; usleep(100000); } throw new RuntimeException('Test wait timed out'); }
function startOriginal(bool $fail = false, bool $logging = false): array {
  global $binary;
  @unlink(OBSERVATION_DIR . '/stop'); @unlink(OBSERVATION_PIDFILE);
  $args = [$binary, '--daemon', '--pidfile=' . OBSERVATION_PIDFILE, '--qnum=300', '--filter-tcp=443'];
  if ($fail) $args[] = '--fail-debug';
  if ($logging) $args[] = '--debug=@' . OBSERVATION_DIR . '/existing.log';
  $process = observationSpawn($args, OBSERVATION_DIR);
  $identity = waitFor(function () { clearstatcache(); $pid = (int)@file_get_contents(OBSERVATION_PIDFILE); return observationIdentity($pid); });
  proc_close($process);
  return $identity;
}
function stateFor(array $identity, string $mode = 'temporary'): array {
  $state = ['token' => bin2hex(random_bytes(24)), 'owner' => 'test', 'phase' => 'starting', 'mode' => $mode, 'original' => $identity, 'domain' => 'youtube.com', 'ip' => '203.0.113.10', 'client' => '192.168.1.2', 'preset' => 'https', 'startedAt' => time(), 'endsAt' => null, 'log' => OBSERVATION_DIR . ($mode === 'existing' ? '/existing.log' : '/trace.log'), 'result' => observationEmptyResult(), 'restored' => false];
  if ($mode === 'existing') { clearstatcache(); $stat = stat($state['log']); $state['logOffset'] = $stat['size']; $state['logInode'] = $stat['ino']; }
  observationWrite(OBSERVATION_DIR . '/state.json', $state);
  return $state;
}
function stopCurrent(): void {
  foreach (routingActiveArguments() as $instance) {
    $id = observationIdentity((int)$instance['pid']);
    if ($id && $id['exe'] === $GLOBALS['binary']) observationSignal($id);
  }
}
try {
  $savedPath = getenv('PATH');
  putenv('PATH=');
  $tools = observationTools();
  verify(count($tools) === 4, 'tools resolved with empty CGI PATH');
  $output = [];
  exec(escapeshellarg($tools['nohup']) . ' ' . escapeshellarg($tools['env']) . ' -i ' . escapeshellarg($tools['sh']) . ' -c ' . escapeshellarg(escapeshellarg($tools['sleep']) . ' 0 && printf OBSERVATION_TOOLS_OK') . ' 2>/dev/null', $output, $code);
  verify($code === 0 && $output === ['OBSERVATION_TOOLS_OK'], 'resolved commands execute with empty CGI PATH');
  putenv($savedPath === false ? 'PATH' : 'PATH=' . $savedPath);
  stopCurrent(); usleep(100000);
  $original = startOriginal(); $state = stateFor($original); observationRun($state);
  $result = observationRead();
  verify($result['phase'] === 'finished' && $result['restored'], 'normal restoration');
  verify($result['result']['hostnamePackets'] > 0, 'real streamed log parsing');
  verify(!is_file($state['log']), 'temporary raw log removed');
  $restored = observationIdentity((int)file_get_contents(OBSERVATION_PIDFILE));
  verify($restored['argv'] === $original['argv'], 'exact original arguments restored');
  observationRestore($state, 'watchdog');
  verify(observationSame($restored), 'recovery idempotent'); stopCurrent();

  $original = startOriginal(true); $state = stateFor($original); observationRun($state); $result = observationRead();
  verify($result['phase'] === 'finished' && $result['restored'] && $result['reason'] === 'worker_error', 'failed diagnostic launch restores original'); stopCurrent();

  $original = startOriginal(false, true); usleep(150000); $state = stateFor($original, 'existing'); observationRun($state); $result = observationRead();
  verify($result['restored'] && observationSame($original), 'passive mode preserves PID');
  verify(is_file($state['log']) && $result['result']['packets'] > 0, 'existing log retained and observed'); stopCurrent();

  $original = startOriginal(); $state = stateFor($original);
  $worker = observationSpawn([PHP_BINARY, '-n', __DIR__ . '/fixtures/observer-child.php', OBSERVATION_DIR], OBSERVATION_DIR);
  waitFor(fn() => (observationRead()['phase'] ?? '') === 'observing');
  proc_terminate($worker, 15); usleep(150000); proc_close($worker);
  observationRestore($state, 'watchdog'); $result = observationRead();
  verify($result['restored'] && $result['reason'] === 'watchdog', 'independent recovery after worker death');
  verify(!is_file($state['log']), 'watchdog deletes raw log'); stopCurrent();

  $original = startOriginal(); $state = stateFor($original);
  $worker = observationSpawn([PHP_BINARY, '-n', __DIR__ . '/fixtures/observer-child.php', OBSERVATION_DIR], OBSERVATION_DIR);
  waitFor(fn() => (observationRead()['phase'] ?? '') === 'observing');
  $active = observationRead(); observationSignal($active['temporary']); @unlink(OBSERVATION_PIDFILE);
  proc_terminate($worker, 15); usleep(150000); proc_close($worker);
  observationRestore($state, 'watchdog'); $result = observationRead();
  verify($result['reason'] === 'external_stop', 'operator stop not undone');
  verify(!is_file(OBSERVATION_PIDFILE), 'no restart after operator stop');
  if (isset($argv[2])) {
    $original = startOriginal(); $state = stateFor($original);
    putenv('REDIRECT_STATUS=1'); putenv('NFQWS_OBSERVE_TOKEN=' . $state['token']); putenv('NFQWS_OBSERVE_TEST_DIR=' . OBSERVATION_DIR);
    $worker = observationSpawn([realpath($argv[2]), '-q', '-f', __DIR__ . '/fixtures/observer-cgi-child.php'], OBSERVATION_DIR);
    waitFor(fn() => (observationRead()['phase'] ?? '') === 'finished'); proc_close($worker);
    $result = observationRead();
    verify($result['restored'] && !empty($result['workerClaimed']), 'production CGI worker claims and restores');
    verify($result['result']['hostnamePackets'] > 0, 'production CGI worker parses packets');
    stopCurrent();
  }
} finally {
  stopCurrent();
  foreach (glob(OBSERVATION_DIR . '/*') as $file) @unlink($file);
  rmdir(OBSERVATION_DIR);
}
echo "OK: $checks Linux process restoration checks\n";
