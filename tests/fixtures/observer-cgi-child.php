<?php
// Test-only bootstrap for the production CGI entry point.
define('OBSERVATION_DIR', getenv('NFQWS_OBSERVE_TEST_DIR'));
define('OBSERVATION_PIDFILE', OBSERVATION_DIR . '/nfqws2.pid');
define('OBSERVATION_SECONDS', 1);
require __DIR__ . '/../../web/public/observation-worker.php';
