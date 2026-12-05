import assert from 'node:assert/strict';
import { assessRoutingProfiles, evaluateProfile } from '../web/src/utils/routingProfiles.ts';
const ip = '192.0.2.1';
const list = (extra = {}) => ({ option: 'hostlist', kind: 'include', matched: true, localExclude: false, complete: true, entries: 1, ...extra });
const profile = (extra = {}) => ({ number: 1, template: false, filters: ['--filter-tcp=443', '--filter-l7=tls'], actions: ['multisplit:pos=1'], lists: [list()], ...extra });
const test = (p, preset = 'https', address = ip) => evaluateProfile(p, preset, address);
let checks = 0;
function expect(p, state, reason, preset = 'https', address = ip) {
  const result = test(p, preset, address);
  assert.equal(result.state, state);
  if (reason) assert.ok(result.reasons.includes(reason), JSON.stringify(result));
  checks++;
}
expect(profile(), 'match');
expect(profile(), 'reject', 'transport', 'quic');
expect(profile({ filters: ['--filter-udp=443', '--filter-l7=quic'] }), 'match', null, 'quic');
expect(profile({ filters: ['--filter-tcp=80'] }), 'reject', 'port');
expect(profile({ filters: ['--filter-tcp=400-500'] }), 'match');
expect(profile({ filters: ['--filter-tcp=*'] }), 'match');
expect(profile({ filters: ['--filter-tcp=~443'] }), 'unknown', 'filter_unknown');
expect(profile({ filters: ['--filter-tcp=65536'] }), 'unknown', 'filter_unknown');
expect(profile({ filters: ['--filter-l7=http'] }), 'reject', 'l7');
expect(profile({ filters: ['--filter-l3=ipv6'] }), 'reject', 'l3');
expect(profile({ filters: ['--filter-l3=ipv6'] }), 'match', null, 'https', '2001:db8::1');
expect(profile({ filters: ['--filter-ssid=Home'] }), 'unknown', 'filter_unknown');
expect(profile({ filters: ['--filter-mark=0x100'] }), 'unknown', 'filter_unknown');
expect(profile({ template: true }), 'reject', 'template');
expect(profile({ filters: ['--skip='] }), 'reject', 'skipped');
expect(profile({ filters: ['--import=h'] }), 'unknown', 'import_unknown');
expect(profile({ filters: ['--diagnostic-unsupported=external-arguments'] }), 'unknown', 'filter_unknown');
expect(profile({ lists: [list({ matched: false })] }), 'reject', 'host_missing');
expect(profile({ lists: [list(), list({ option: 'hostlist-exclude', kind: 'exclude' })] }), 'reject', 'host_excluded');
expect(profile({ lists: [list(), list({ matched: null, complete: false })] }), 'match');
expect(profile({ lists: [list(), list({ option: 'hostlist-exclude', kind: 'exclude', matched: null, complete: false })] }), 'unknown', 'list_unknown');
expect(profile({ lists: [list({ option: 'hostlist-auto', kind: 'auto', localExclude: true, matched: false })] }), 'reject', 'host_excluded');
expect(profile({ lists: [list({ entries: 0, matched: false })] }), 'unknown', 'empty_list');
const iplist = list({ option: 'ipset', byIp: { [ip]: false, '2001:db8::1': true } });
expect(profile({ lists: [list(), iplist] }), 'reject', 'ip_missing');
expect(profile({ lists: [list(), iplist] }), 'match', null, 'https', '2001:db8::1');
expect(profile({ lists: [list(), { ...iplist, kind: 'exclude', option: 'ipset-exclude' }] }), 'match');
expect(profile({ lists: [list(), { ...iplist, kind: 'exclude', option: 'ipset-exclude' }] }), 'reject', 'ip_excluded', 'https', '2001:db8::1');
expect(profile({ lists: [list({ option: 'ipset' })] }), 'unknown', 'list_unknown');
expect(profile({ lists: [list({ option: 'ipset', entries: 0, matched: false, byIp: { [ip]: false } }), list({ option: 'ipset-ip', matched: false, byIp: { [ip]: false } })] }), 'reject', 'ip_missing');
expect(profile({ actions: [], lists: [] }), 'match'); // pass-through still selects a profile
expect(profile({ filters: ['--filter-tcp=443', '--payload=http_req', '--out-range=x'] }), 'match'); // packet conditions do not select profiles
const assess = (...profiles) => assessRoutingProfiles([{ pid: '10', profiles }], 'https', ip);
let result = assess(profile(), profile({ number: 2 }));
assert.equal(result.selected.length, 1);
assert.equal(result.rejected[0].verdict.reasons[0], 'shadowed'); checks++;
result = assess(profile({ filters: ['--filter-mark=1'] }), profile({ number: 2 }));
assert.equal(result.selected.length, 0);
assert.ok(result.uncertain[1].verdict.reasons.includes('earlier_unknown')); checks++;
result = assess(profile({ filters: ['--filter-udp=443'] }), profile({ number: 2 }));
assert.equal(result.selected[0].profile.number, 2); checks++;
result = assess(profile({ lists: [], actions: [] }), profile({ number: 2 }));
assert.equal(result.selected[0].profile.actions.length, 0);
assert.equal(result.rejected[0].verdict.reasons[0], 'shadowed'); checks++;
const emptyIp = list({ option: 'ipset', entries: 0, matched: false, byIp: { [ip]: false } });
const sentinelIp = list({ option: 'ipset-ip', matched: false, byIp: { [ip]: false } });
const typical = [{ pid: '10', profiles: [
  profile({ number: 1, filters: ['--filter-udp=19294-19344,50000-50100', '--filter-l7=discord,stun'], lists: [] }),
  profile({ number: 2, filters: [], actions: [], lists: [list({ matched: false })] }),
  profile({ number: 3, filters: ['--filter-udp=443', '--filter-l7=quic'], lists: [emptyIp, sentinelIp] }),
  profile({ number: 4, filters: ['--filter-udp=443', '--filter-l7=quic'] }),
  profile({ number: 5, filters: ['--filter-tcp=443,80,1984,5222,8443', '--filter-l7=http,tls,mtproto'], lists: [emptyIp, sentinelIp] }),
  profile({ number: 6, filters: ['--filter-tcp=443,80,1984,5222,8443', '--filter-l7=http,tls,mtproto'] }),
] }];
assert.equal(assessRoutingProfiles(typical, 'https', ip).selected[0].profile.number, 6); checks++;
assert.equal(assessRoutingProfiles(typical, 'quic', ip).selected[0].profile.number, 4); checks++;
console.log(`OK: ${checks} profile-selection checks`);
