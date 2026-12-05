// Cross-platform equivalent of web.mk's Entware package layout.
import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

const root = fileURLToPath(new URL('../', import.meta.url));
const output = path.resolve(process.argv[2] || path.join(root, 'out'));
const version = `${(await readFile(path.join(root, 'VERSION'), 'utf8')).trim()}+routing4`;

async function unixText(relativePath) {
  return (await readFile(path.join(root, relativePath), 'utf8')).replace(/\r\n?/g, '\n');
}

function tar(entries) {
  const chunks = [];
  for (const { name, content, mode = 0o644 } of entries) {
    if (Buffer.byteLength(name) > 100) throw new Error(`Tar path too long: ${name}`);
    const data = Buffer.isBuffer(content) ? content : Buffer.from(content);
    const header = Buffer.alloc(512);
    header.write(name, 0, 100);
    const octal = (value, offset, length) => header.write(value.toString(8).padStart(length - 1, '0') + '\0', offset, length);
    octal(mode, 100, 8); octal(0, 108, 8); octal(0, 116, 8);
    octal(data.length, 124, 12); octal(Math.floor(Date.now() / 1000), 136, 12);
    header.fill(32, 148, 156); header.write('0', 156);
    header.write('ustar\0', 257); header.write('00', 263);
    header.write('root', 265); header.write('root', 297);
    const checksum = header.reduce((sum, byte) => sum + byte, 0);
    header.write(checksum.toString(8).padStart(6, '0') + '\0 ', 148, 8);
    chunks.push(header, data, Buffer.alloc((512 - data.length % 512) % 512));
  }
  chunks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(chunks));
}

const data = [];
async function collect(directory, prefix) {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    if (entry.isDirectory()) await collect(path.join(directory, entry.name), `${prefix}/${entry.name}`);
    else if (entry.isFile()) data.push({ name: `${prefix}/${entry.name}`, content: await readFile(path.join(directory, entry.name)) });
  }
}
await collect(path.join(root, 'web/dist'), './opt/share/www/nfqws');
for (const name of ['index.html', 'index.php', 'routing.php']) {
  if (!data.some((entry) => entry.name.endsWith(`/${name}`))) throw new Error(`Build first: missing ${name}`);
}
if (data.some((entry) => entry.name.endsWith('/mockServiceWorker.js'))) throw new Error('Production package must not include mock service worker');
data.push({ name: './opt/etc/lighttpd/conf.d/80-nfqws.conf', content: await unixText('etc/lighttpd/conf.d/entware.conf') });
data.push({ name: './opt/etc/nfqws_web.conf', content: await unixText('etc/nfqws_web.conf') });
const control = tar([
  { name: './control', content: `Package: nfqws-keenetic-web\nVersion: ${version}\nDepends: php8-cgi, php8-mod-session, php8-mod-curl, lighttpd, lighttpd-mod-cgi, lighttpd-mod-setenv, lighttpd-mod-rewrite, lighttpd-mod-redirect\nLicense: MIT\nSection: net\nURL: https://github.com/1tah/nfqws-keenetic-web\nArchitecture: all\nDescription: NFQWS2 web interface with routing diagnostics preview\n\n` },
  { name: './conffiles', content: await unixText('ipk/conffiles') },
  { name: './postinst', content: await unixText('ipk/postinst'), mode: 0o755 },
]);
await mkdir(output, { recursive: true });
const target = path.join(output, `nfqws-keenetic-web_${version}_all_entware.ipk`);
await writeFile(target, tar([
  { name: './control.tar.gz', content: control },
  { name: './data.tar.gz', content: tar(data) },
  { name: './debian-binary', content: '2.0\n' },
]));
console.log(target);
