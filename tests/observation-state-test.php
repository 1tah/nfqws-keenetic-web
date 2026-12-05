<?php
define('ROOT_DIR', '/opt');
define('OBSERVATION_DIR', sys_get_temp_dir() . '/nfqws-observe-state-' . bin2hex(random_bytes(6)));
require __DIR__ . '/../web/public/routing.php';
require __DIR__ . '/../web/public/observation.php';
mkdir(OBSERVATION_DIR, 0700);
$checks = 0;
function verify($condition, $message) { global $checks; $checks++; if (!$condition) throw new RuntimeException($message); }
$token = str_repeat('a', 48);
$state = ['token' => $token, 'owner' => 'owner', 'phase' => 'starting', 'mode' => 'temporary', 'startedAt' => time() - 11, 'original' => ['argv' => ['PRIVATE']], 'log' => '/PRIVATE', 'result' => observationEmptyResult()];
try {
  observationWrite(OBSERVATION_DIR . '/state.json', $state);
  observationExpireUnclaimed();
  verify(observationRead()['phase'] === 'error', 'unstarted worker releases stale state');
  verify(observationClaim($token) === null, 'late worker cannot act after expiration');
  $state['startedAt'] = time(); observationWrite(OBSERVATION_DIR . '/state.json', $state);
  $claimed = observationClaim($token);
  verify($claimed['workerClaimed'] === true, 'worker claims state');
  verify(observationClaim($token) === null, 'duplicate worker refused');
  verify(observationClaim(str_repeat('b', 48)) === null, 'wrong token refused');
  $claimed['phase'] = 'observing'; verify(observationPublishActive($claimed), 'active result published');
  $restoring = $claimed; $restoring['phase'] = 'restoring'; observationWrite(OBSERVATION_DIR . '/state.json', $restoring);
  verify(!observationPublishActive($claimed), 'stale worker cannot overwrite restoration');
  $public = observationPublic($restoring, 'owner');
  verify(!str_contains(json_encode($public), 'PRIVATE') && !str_contains(json_encode($public), $token), 'private command line, log path and token never returned');
  $other = observationPublic($restoring, 'another');
  verify($other['busy'] && $other['observation'] === null, 'session isolation');
  try { observationStop('another'); throw new RuntimeException('other owner stopped observation'); }
  catch (RuntimeException $e) { verify(str_contains($e->getMessage(), 'another session'), 'stop ownership'); }
} finally {
  foreach (glob(OBSERVATION_DIR . '/*') as $file) unlink($file);
  rmdir(OBSERVATION_DIR);
}
echo "OK: $checks observer state and ownership checks\n";
