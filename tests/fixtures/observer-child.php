<?php
define('ROOT_DIR', '/opt');
define('CONF_DIR', '/etc/nfqws2');
define('OBSERVATION_DIR', $argv[1]);
define('OBSERVATION_PIDFILE', $argv[1] . '/nfqws2.pid');
define('OBSERVATION_SECONDS', 5);
require __DIR__ . '/../../web/public/routing.php';
require __DIR__ . '/../../web/public/observation.php';
observationRun(observationRead());
