// Inspect the actual installation boundary, including archive permissions and bytes.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { gunzipSync } from 'node:zlib';

function unpack(gzip) {
  const buffer = gunzipSync(gzip);
  const entries = new Map();
  for (let offset = 0; buffer[offset];) {
    const header = buffer.subarray(offset, offset + 512);
    const name = header.subarray(0, 100).toString().split('\0')[0];
    const size = parseInt(header.subarray(124, 136).toString(), 8);
    const mode = parseInt(header.subarray(100, 108).toString(), 8);
    const stored = parseInt(header.subarray(148, 156).toString(), 8);
    const checksum = header.reduce((sum, byte, index) => sum + (index >= 148 && index < 156 ? 32 : byte), 0);
    assert.equal(checksum, stored, `tar checksum: ${name}`);
    entries.set(name, { content: buffer.subarray(offset + 512, offset + 512 + size), mode });
    offset += 512 + Math.ceil(size / 512) * 512;
  }
  return entries;
}
const outer = unpack(await readFile(process.argv[2]));
assert.equal(outer.get('./debian-binary').content.toString(), '2.0\n');
const control = unpack(outer.get('./control.tar.gz').content);
assert.equal(control.get('./conffiles').content.toString(), '/opt/etc/nfqws_web.conf\n');
assert.equal(control.get('./postinst').mode, 0o755);
for (const [name, entry] of control) assert.ok(!entry.content.includes(13), `CR byte in ${name}`);
const data = unpack(outer.get('./data.tar.gz').content);
for (const name of ['./opt/etc/nfqws_web.conf', './opt/etc/lighttpd/conf.d/80-nfqws.conf']) {
  assert.ok(!data.get(name).content.includes(13), `CR byte in ${name}`);
}
assert.ok(data.has('./opt/share/www/nfqws/routing.php'));
assert.ok(data.has('./opt/share/www/nfqws/observation.php'));
assert.ok(data.has('./opt/share/www/nfqws/observation-worker.php'));
assert.ok(!data.has('./opt/share/www/nfqws/mockServiceWorker.js'));
console.log('OK: package archives, conffiles LF, executable postinst, config LF, routing API, no MSW');
