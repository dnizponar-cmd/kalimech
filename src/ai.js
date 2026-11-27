/* ---------- Claude API proxy ----------
   The browser (or your own app) talks to /api/ai/*; only this Worker talks to api.anthropic.com.
   The Anthropic key lives in the ANTHROPIC_API_KEY secret (npx wrangler secret put ANTHROPIC_API_KEY):
   it is never sent to a visitor, never logged and never echoed back in an error.

   Two ways to be let in (see README, "Claude API proxy"):
   1. Your own apps or scripts: Authorization: Bearer <token>, where the token is one of AI_CLIENT_TOKENS (a secret, comma-separated).
   2. Visitors on kalimech.com: pass a Cloudflare Turnstile check at POST /api/ai/session, which sets a signed,
      HttpOnly cookie for 30 minutes. Cookie requests must also come from the site itself (Origin + X-KaliMech header).

   Rate limits (Workers rate-limit bindings in wrangler.toml), checked before anything is sent to Anthropic:
   AI_RL per caller, AI_RL_ALL for the whole site, AI_SESSION_RL per IP for new sessions.
   If a binding or secret is missing the proxy refuses to run instead of running without limits. */

const ANTHROPIC_URL = 'https://api.anthropic.com/v1/messages';
const ANTHROPIC_VERSION = '2023-06-01';
const SESSION_MIN = 30;
const te = new TextEncoder();
const b64url = (u8) => { let s = ''; for (const b of u8) s += String.fromCharCode(b); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); };
const unb64url = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const sha = async (t) => hex(await crypto.subtle.digest('SHA-256', te.encode(String(t))));
function same(a, b) { a = te.encode(a); b = te.encode(b); if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; }

const on = (env) => String(env.AI_PROXY || 'off').toLowerCase() === 'on';
const intVar = (v, d, lo, hi) => { const n = parseInt(v, 10); return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : d; };
const models = (env) => String(env.AI_MODELS || 'claude-haiku-5-5').split(',').map((s) => s.trim()).filter(Boolean);

/* signed session cookie: base64url(json).base64url(hmac) */
async function hmacKey(env) { return crypto.subtle.importKey('raw', te.encode(env.AI_SESSION_KEY), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']); }
async function signSession(env, payload) {
  const body = b64url(te.encode(JSON.stringify(payload)));
  return body + '.' + b64url(new Uint8Array(await crypto.subtle.sign('HMAC', await hmacKey(env), te.encode(body))));
}
async function readSession(env, tok) {
  if (!tok || tok.length > 400) return null;
  const [body, sig] = tok.split('.');
  if (!body || !sig) return null;
  let ok = false; try { ok = await crypto.subtle.verify('HMAC', await hmacKey(env), unb64url(sig), te.encode(body)); } catch { return null; }
  if (!ok) return null;
  try { const p = JSON.parse(new TextDecoder().decode(unb64url(body))); return p && p.exp > Date.now() && typeof p.sid === 'string' ? p : null; } catch { return null; }
}

/* who is calling? -> { id, kind } or null */
async function caller(req, env, h) {
  const auth = req.headers.get('authorization') || '';
  if (auth) {
    const m = /^Bearer ([A-Za-z0-9._~-]{24,200})$/.exec(auth);
    if (!m || !env.AI_CLIENT_TOKENS) return null;
    const want = await sha(m[1]);
    for (const t of String(env.AI_CLIENT_TOKENS).split(',').map((s) => s.trim()).filter(Boolean)) if (same(await sha(t), want)) return { id: 'tok:' + want.slice(0, 16), kind: 'app' };
    return null;
  }
  // cookie callers must be the site itself (blocks other sites from using a visitor's cookie)
  const base = new URL(env.BASE_URL).origin, sfs = req.headers.get('sec-fetch-site');
  if (req.headers.get('origin') !== base || req.headers.get('x-kalimech') !== '1' || (sfs && sfs !== 'same-origin')) return null;
  const s = await readSession(env, h.cookies(req)[h.cookieName(env, 'km_ai')]);
  return s ? { id: 'ses:' + s.sid, kind: 'site' } : null;
}

async function limit(binding, key) { return (await binding.limit({ key })).success; }

/* keep only what we allow through: text conversations, our models, capped length */
function cleanRequest(env, b, kind) {
  const allowed = models(env), maxTok = intVar(env.AI_MAX_TOKENS, 1024, 1, 8192), maxChars = intVar(env.AI_MAX_INPUT_CHARS, 20000, 100, 200000);
  const model = b.model === undefined ? allowed[0] : b.model;
  if (!allowed.includes(model)) return { error: 'That model is not allowed here.' };
  const mt = b.max_tokens === undefined ? maxTok : b.max_tokens;
  if (!Number.isInteger(mt) || mt < 1) return { error: 'max_tokens must be a whole number.' };
  if (!Array.isArray(b.messages) || b.messages.length < 1 || b.messages.length > 40) return { error: 'Send 1 to 40 messages.' };
  let chars = 0;
  const messages = [];
  for (const m of b.messages) {
    if (!m || (m.role !== 'user' && m.role !== 'assistant')) return { error: 'Each message needs role "user" or "assistant".' };
    let content;
    if (typeof m.content === 'string') { content = m.content; chars += content.length; }
    else if (Array.isArray(m.content) && m.content.length && m.content.length <= 20) {
      content = [];
      for (const c of m.content) { if (!c || c.type !== 'text' || typeof c.text !== 'string') return { error: 'Only text content is allowed.' }; content.push({ type: 'text', text: c.text }); chars += c.text.length; }
    } else return { error: 'Message content must be text.' };
    messages.push({ role: m.role, content });
  }
  if (messages[0].role !== 'user') return { error: 'The first message must be from the user.' };
  const out = { model, max_tokens: Math.min(mt, maxTok), messages };
  // visitors get the site's own system prompt; only your own apps may set one
  const sys = kind === 'app' && typeof b.system === 'string' ? b.system : env.AI_SYSTEM || '';
  if (sys) { out.system = sys.slice(0, 8000); chars += out.system.length; }
  if (chars > maxChars) return { error: 'The conversation is too long. Start a new one.' };
  if (b.temperature !== undefined) { if (typeof b.temperature !== 'number' || b.temperature < 0 || b.temperature > 1) return { error: 'temperature must be between 0 and 1.' }; out.temperature = b.temperature; }
  if (b.stream === true) out.stream = true;
  return { body: out };   // tools, metadata, images, files and anything else are dropped
}

export async function aiRoute(req, env, ctx, p, h) {
  const { json, readJson, alert } = h;
  if (!on(env)) return json(env, 404, { error: 'Not found.' });
  if (!env.ANTHROPIC_API_KEY || !env.AI_SESSION_KEY || !env.AI_RL || !env.AI_RL_ALL || !env.AI_SESSION_RL) return json(env, 503, { error: 'The AI helper is not set up.' });
  if (req.method !== 'POST') return json(env, 405, { error: 'Use POST.' });
  const ip = req.headers.get('cf-connecting-ip') || 'unknown';

  if (p === '/api/ai/session') {
    const base = new URL(env.BASE_URL);
    if (req.headers.get('origin') !== base.origin || req.headers.get('x-kalimech') !== '1') return json(env, 403, { error: 'Request blocked.' });
    if (!(await limit(env.AI_SESSION_RL, 'ip:' + ip))) return json(env, 429, { error: 'Too many tries. Wait a minute.' });
    if (!env.TURNSTILE_SECRET) return json(env, 503, { error: 'The AI helper is not set up.' });
    const b = await readJson(req);
    const tok = typeof b.turnstile === 'string' ? b.turnstile.slice(0, 2048) : '';
    if (!tok) return json(env, 400, { error: 'Complete the check first.' });
    const f = new FormData(); f.append('secret', env.TURNSTILE_SECRET); f.append('response', tok); f.append('remoteip', ip);
    let v = {};
    try { v = await (await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: f, signal: AbortSignal.timeout(8000) })).json(); } catch { return json(env, 502, { error: 'Could not check. Try again.' }); }
    if (!v.success || (v.hostname && v.hostname !== base.hostname && v.hostname !== 'www.' + base.hostname)) return json(env, 403, { error: 'The check failed. Try again.' });
    const sid = b64url(crypto.getRandomValues(new Uint8Array(18))), exp = Date.now() + SESSION_MIN * 60e3;
    const cookie = [`${h.cookieName(env, 'km_ai')}=${await signSession(env, { sid, exp })}`, 'Path=/', 'HttpOnly', 'SameSite=Strict', `Max-Age=${SESSION_MIN * 60}`, ...(h.secure(env) ? ['Secure'] : [])].join('; ');
    return json(env, 200, { ok: true, expiresAt: exp }, [cookie]);
  }

  if (p !== '/api/ai/messages') return json(env, 404, { error: 'Not found.' });
  const who = await caller(req, env, h);
  if (!who) return json(env, 401, { error: 'Not signed in to the AI helper.' }, [], { 'WWW-Authenticate': 'Bearer' });
  if (!(await limit(env.AI_RL, who.id)) || (who.kind === 'site' && !(await limit(env.AI_RL, 'ip:' + ip)))) return json(env, 429, { error: 'Too many requests. Wait a minute.' }, [], { 'Retry-After': '60' });
  if (!(await limit(env.AI_RL_ALL, 'all'))) return json(env, 503, { error: 'The AI helper is busy. Try again in a minute.' }, [], { 'Retry-After': '60' });

  const c = cleanRequest(env, await readJson(req), who.kind);
  if (c.error) return json(env, 400, { error: c.error });

  let r;
  try {
    r = await fetch(ANTHROPIC_URL, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-api-key': env.ANTHROPIC_API_KEY, 'anthropic-version': ANTHROPIC_VERSION },
      body: JSON.stringify(c.body), signal: AbortSignal.timeout(120000),
    });
  } catch { return json(env, 504, { error: 'Claude did not answer in time. Try again.' }); }

  if (!r.ok) {
    // never pass Anthropic's raw error or headers through
    let type = ''; try { type = ((await r.json()).error || {}).type || ''; } catch {}
    console.log(JSON.stringify({ ai: 'upstream_error', status: r.status, type, who: who.id }));
    if (r.status === 401 || r.status === 403) { ctx.waitUntil(alert(env, 'ai', `Anthropic rejected the API key (${r.status}). Check ANTHROPIC_API_KEY.`).catch(() => {})); return json(env, 502, { error: 'The AI helper is not available right now.' }); }
    if (r.status === 400) return json(env, 400, { error: 'Claude could not use that request.' });
    if (r.status === 429 || r.status === 529 || r.status >= 500) return json(env, 503, { error: 'Claude is busy. Try again in a minute.' }, [], { 'Retry-After': '30' });
    return json(env, 502, { error: 'The AI helper is not available right now.' });
  }

  const extra = { 'Cache-Control': 'no-store' };
  if (c.body.stream) {
    const hd = h.withHeaders(env, new Headers(), { ...extra, 'Content-Type': 'text/event-stream; charset=utf-8', 'Content-Security-Policy': "default-src 'none'" });
    console.log(JSON.stringify({ ai: 'stream', who: who.id, model: c.body.model }));
    return new Response(r.body, { status: 200, headers: hd });
  }
  const data = await r.json();
  console.log(JSON.stringify({ ai: 'ok', who: who.id, model: c.body.model, in: data.usage && data.usage.input_tokens, out: data.usage && data.usage.output_tokens }));
  return json(env, 200, data);
}
