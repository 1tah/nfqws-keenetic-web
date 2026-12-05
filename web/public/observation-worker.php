<?php
// Invoked only by the authenticated API's detached worker/watchdog, never by HTTP.
if (isset($_SERVER['REQUEST_METHOD']) || !preg_match('/^[a-f0-9]{48}$/D', getenv('NFQWS_OBSERVE_TOKEN') ?: '')) { http_response_code(404); exit; }
define('ROOT_DIR', '/opt');
define('CONF_DIR', '/etc/nfqws2');
require __DIR__ . '/routing.php';
require __DIR__ . '/observation.php';
$state = observationRead();
if (!$state || !hash_equals($state['token'], getenv('NFQWS_OBSERVE_TOKEN')) || observationDone($state) && $state['phase'] !== 'recovery_failed') exit;
set_time_limit(0);
if (getenv('NFQWS_OBSERVE_RECOVER') === '1') observationRestore($state, 'watchdog');
else {
  $state = observationClaim(getenv('NFQWS_OBSERVE_TOKEN'));
  if ($state) observationRun($state);
}
