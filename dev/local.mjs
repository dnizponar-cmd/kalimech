// Local test harness: runs src/worker.js in Node 22 with a D1 stand-in (node:sqlite) and the public/ folder as assets.
// Usage: node dev/local.mjs [port]   (needs no packages)
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import worker from '../src/worker.js';

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const port = +(process.argv[2] || 8787);
const dbFile = process.env.LOCAL_DB || path.join(root, 'dev', 'local.db');
const sq = new DatabaseSync(dbFile);
sq.exec('PRAGMA foreign_keys=ON;');
sq.exec(fs.readFileSync(path.join(root, 'migrations', '0001_init.sql'), 'utf8'));

class Stmt {
  constructor(sql, args = []) { this.sql = sql; this.args = args; }
  bind(...a) { return new Stmt(this.sql, a); }
  _s() { return sq.prepare(this.sql); }
  async first(col) { const r = this._s().get(...this.args); if (!r) return null; const o = { ...r }; return col ? o[col] : o; }
  async all() { return { results: this._s().all(...this.args).map((r) => ({ ...r })), success: true, meta: {} }; }
  async run() { const r = this._s().run(...this.args); return { success: true, meta: { changes: Number(r.changes), last_row_id: Number(r.lastInsertRowid) } }; }
  _sync() { const s = this._s(); if (/^\s*(select|with)|returning/i.test(this.sql)) return { results: s.all(...this.args).map((r) => ({ ...r })), success: true, meta: {} }; const r = s.run(...this.args); return { results: [], success: true, meta: { changes: Number(r.changes) } }; }
}
const DB = { prepare: (sql) => new Stmt(sql), batch: async (list) => { sq.exec('BEGIN'); try { const out = list.map((s) => s._sync()); sq.exec('COMMIT'); return out; } catch (e) { sq.exec('ROLLBACK'); throw e; } } };
const TYPES = { '.html': 'text/html; charset=utf-8', '.png': 'image/png', '.svg': 'image/svg+xml', '.ico': 'image/x-icon', '.txt': 'text/plain; charset=utf-8', '.xml': 'application/xml', '.webmanifest': 'application/manifest+json' };
const ASSETS = { fetch: async (req) => { const p = path.join(root, 'public', decodeURIComponent(new URL(req.url).pathname)); if (!p.startsWith(path.join(root, 'public')) || !fs.existsSync(p) || fs.statSync(p).isDirectory()) return new Response('nf', { status: 404 }); return new Response(fs.readFileSync(p), { headers: { 'Content-Type': TYPES[path.extname(p)] || 'application/octet-stream' } }); } };
const env = { DB, ASSETS, BASE_URL: process.env.BASE_URL || `http://localhost:${port}`, ENVIRONMENT: 'development', MAIL_FROM: 'KaliMech <dev@localhost>', SECRET_KEY: process.env.SECRET_KEY || 'a'.repeat(64), RESEND_API_KEY: '', ALERT_WEBHOOK_URL: process.env.ALERT_WEBHOOK_URL || '', SECURITY_EMAIL: 'security@localhost', ACCOUNTS: process.env.ACCOUNTS || 'off' };

http.createServer(async (nreq, nres) => {
  const chunks = []; for await (const c of nreq) chunks.push(c);
  const headers = new Headers(); for (const [k, v] of Object.entries(nreq.headers)) headers.set(k, Array.isArray(v) ? v.join(', ') : v);
  headers.set('cf-connecting-ip', String(nreq.headers['x-test-ip'] || nreq.socket.remoteAddress));
  const req = new Request(env.BASE_URL + nreq.url, { method: nreq.method, headers, body: ['GET', 'HEAD'].includes(nreq.method) ? undefined : Buffer.concat(chunks) });
  const waits = []; const res = await worker.fetch(req, env, { waitUntil: (p) => waits.push(p) });
  const h = {}; res.headers.forEach((v, k) => { if (k !== 'set-cookie') h[k] = v; });
  const sc = res.headers.getSetCookie ? res.headers.getSetCookie() : []; if (sc.length) h['set-cookie'] = sc;
  nres.writeHead(res.status, h); nres.end(Buffer.from(await res.arrayBuffer()));
  await Promise.allSettled(waits);
}).listen(port, '127.0.0.1', () => console.log(`KaliMech (Worker) on ${env.BASE_URL}`));
setInterval(() => worker.scheduled({}, env, { waitUntil() {} }).catch(console.error), 3600e3).unref();
