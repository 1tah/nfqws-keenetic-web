<?php
require __DIR__ . '/../web/public/observation.php';
$checks = 0;
function verify($condition, $message) { global $checks; $checks++; if (!$condition) throw new RuntimeException($message); }
$target = ['domain' => 'youtube.com', 'ip' => '203.0.113.10', 'client' => '192.168.1.2', 'preset' => 'https'];
function packet(int $id, string $src = '192.168.1.2', string $host = 'youtube.com', string $proto = 'tcp'): array {
  return ["packet: id=$id len=300 mark=00000000 ifin=br0(2) ifout=ppp0(3)", "IP4: $src => 203.0.113.10 proto=$proto ttl=64 sport=50000 dport=443 flags=A", "TCP: len=200 : SECRET_PAYLOAD_DO_NOT_RETURN", "hostname: $host", 'desync profile 6 (tls) matches', "* lua 'multisplit_6_1' : desync", "packet: id=$id drop"];
}
$parser = observationParser();
foreach (packet(1) as $line) observationParseLine($parser, $line, $target);
verify($parser['result']['packets'] === 1, 'queue packet');
verify($parser['result']['hostnamePackets'] === 1, 'hostname evidence');
verify($parser['result']['profiles'][6] === 1, 'actual profile');
verify($parser['result']['actions']['multisplit_6_1'] === 1, 'Lua invocation');
verify($parser['result']['verdicts']['drop'] === 1, 'original packet verdict');
verify(!str_contains(json_encode($parser['result']), 'SECRET'), 'payload not returned');
foreach (packet(2, '192.168.1.3') as $line) observationParseLine($parser, $line, $target);
verify($parser['result']['packets'] === 1, 'other client ignored');
foreach (packet(3, '192.168.1.2', 'youtube.com', 'udp') as $line) observationParseLine($parser, $line, $target);
verify($parser['result']['packets'] === 1, 'other transport ignored');
foreach (packet(4, '192.168.1.2', 'other.example') as $line) observationParseLine($parser, $line, $target);
verify($parser['result']['packets'] === 2 && $parser['result']['hostnamePackets'] === 1, 'shared IP not domain evidence');
$parser = observationParser();
foreach (packet(5) as $line) observationParseLine($parser, $line, $target);
foreach (['packet: id=6 len=100 mark=00000000 ifin=ppp0(3) ifout=br0(2)', 'IP4: 203.0.113.10 => 192.168.1.2 proto=tcp ttl=64 sport=443 dport=50000 flags=A', 'using cached desync profile 6 (tls)', 'packet: id=6 pass unmodified'] as $line) observationParseLine($parser, $line, $target);
verify($parser['result']['hostnamePackets'] === 2, 'hostname follows same reverse flow');
verify($parser['result']['events'][1]['direction'] === 'in', 'reply direction');
verify($parser['result']['events'][1]['interface'] === 'ppp0', 'reply interface');
foreach (packet(7, '192.168.1.2', 'a.youtube.com') as $line) observationParseLine($parser, $line, $target);
verify($parser['result']['hostnamePackets'] === 3, 'subdomain evidence');
for ($i = 8; $i < 50; $i++) foreach (packet($i) as $line) observationParseLine($parser, $line, $target);
verify(count($parser['result']['events']) === 30, 'event retention limit');
$args = ['/opt/usr/bin/nfqws2', '--daemon', '--pidfile=/opt/var/run/nfqws2.pid', '--debug=syslog', '--qnum=300', '--lua-init=@/opt/lib.lua', '--filter-tcp=443'];
$temporary = observationTemporaryArgs($args, '/tmp/test.log');
verify(!in_array('--daemon', $temporary, true) && !in_array('--debug=syslog', $temporary, true), 'temporary foreground logging');
verify(in_array('--pidfile=/opt/var/run/nfqws2.pid', $temporary, true) && in_array('--qnum=300', $temporary, true) && in_array('--filter-tcp=443', $temporary, true), 'queue, pidfile and filters preserved');
verify(end($temporary) === '--debug=@/tmp/test.log', 'private diagnostic log');
verify(observationIdentity(0) === null, 'invalid PID rejected');
$rules = ['-A nfqws_post -j NFQUEUE --queue-num 300 --queue-bypass'];
verify(observationRulesBypass($rules, '300') === ['found' => true, 'safe' => true], 'bypass verified');
verify(!observationRulesBypass(['-A x -j NFQUEUE --queue-num 300'], '300')['safe'], 'no consumer would block: refuse');
verify(!observationRulesBypass(['-A x -j NFQUEUE'], '0')['safe'], 'default queue zero recognized');
verify(!observationRulesBypass(['-A x -j NFQUEUE --queue-balance 300:301 --queue-bypass'], '300')['safe'], 'unsupported queue balance refused');
verify(!observationRulesBypass($rules, '301')['found'], 'other queue not evidence');
echo "OK: $checks observation parser checks\n";
