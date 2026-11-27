// Builds a plain static copy of KaliMech (accounts off) that can be uploaded to Cloudflare
// from the dashboard by drag and drop, with no terminal and no Worker code.
//   node dev/build-static.mjs https://your-address
// Output: dist-static/ and dist-static.zip-ready folder. Security headers go in dist-static/_headers.
import { readFileSync, writeFileSync, mkdirSync, rmSync, cpSync, readdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const base = (process.argv[2] || '').replace(/\/$/, '');
if (!/^https:\/\/[a-z0-9.-]+$/i.test(base)) { console.error('Usage: node dev/build-static.mjs https://your-address'); process.exit(1); }
const out = join(root, 'dist-static');
rmSync(out, { recursive: true, force: true });
cpSync(join(root, 'public'), out, { recursive: true });

const hashes = new Set();
for (const f of ['index.html', '404.html']) {
  let html = readFileSync(join(out, f), 'utf8').replaceAll('https://kalimech.example.com', base);
  for (const m of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) hashes.add("'sha256-" + createHash('sha256').update(m[1], 'utf8').digest('base64') + "'");
  writeFileSync(join(out, f), html);
}
for (const f of ['robots.txt', 'sitemap.xml', 'site.webmanifest']) writeFileSync(join(out, f), readFileSync(join(out, f), 'utf8').replaceAll('https://kalimech.example.com', base));

const csp = ["default-src 'self'", `script-src ${[...hashes].join(' ')} https://static.cloudflareinsights.com`, "style-src 'self' 'unsafe-inline'", "img-src 'self' data: blob:", "font-src 'self'",
  "connect-src 'self' https://cloudflareinsights.com", "object-src 'none'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'", "manifest-src 'self'", 'upgrade-insecure-requests'].join('; ');
writeFileSync(join(out, '_headers'), `/*
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
  X-Frame-Options: DENY
  Cross-Origin-Opener-Policy: same-origin
  Cross-Origin-Resource-Policy: same-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()
  Strict-Transport-Security: max-age=31536000; includeSubDomains
  Content-Security-Policy: ${csp}
`);
mkdirSync(join(out, '.well-known'), { recursive: true });
writeFileSync(join(out, '.well-known', 'security.txt'), `Contact: mailto:hello@kalimech.com\nExpires: ${new Date(Date.now() + 365 * 864e5).toISOString()}\nPreferred-Languages: en, tr, es, zh, it\nCanonical: ${base}/.well-known/security.txt\n`);
console.log('Built', out, '\nFiles:', readdirSync(out).join(', '), '\nScript hashes:', hashes.size);
