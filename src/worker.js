/*
 * KaliMech on Cloudflare Workers + D1.
 * Serves the site from static assets and runs accounts, saved designs, download history and projects.
 * Uses only Web standard APIs (WebCrypto, fetch), so it also runs in the local Node test harness.
 *
 * Security in short:
 *  - Passwords: PBKDF2-HMAC-SHA256, 600,000 iterations, per-user salt, constant-time compare.
 *  - Sessions: random 256-bit token in an HttpOnly, Secure, SameSite=Lax __Host- cookie; only its SHA-256 hash is stored.
 *  - Optional two-step login (TOTP, RFC 6238) with one-time recovery codes; secrets encrypted with AES-256-GCM.
 *  - New-device login emails; "log out other devices"; list and end single sessions.
 *  - Every API call needs a custom header and same-site fetch metadata; changes also need our exact Origin (CSRF).
 *  - Rate limits stored in D1; same answers whether or not an email exists.
 *  - An account exists only after its email link is opened; each sign-up link carries its own password.
 *  - Strict Content-Security-Policy with a fresh nonce per page, HSTS, no framing, no sniffing.
 *  - Only listed paths are served; everything else (/admin, /.env, /wp-login.php …) gets the same 404 page.
 */
import { aiRoute } from './ai.js';

const SESSION_DAYS = 30;
const POLICY_VERSION = '2026-11-25'; // change when Terms or Privacy policy change; users re-accept
const LANGS = ['en', 'tr', 'es', 'zh', 'it'];
const PBKDF2_ITER = 600000;
const te = new TextEncoder();

/* ---------- small helpers ---------- */
const b64 = (u8) => { let s = ''; for (const b of u8) s += String.fromCharCode(b); return btoa(s); };
const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const b64url = (u8) => b64(u8).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const rnd = (n) => crypto.getRandomValues(new Uint8Array(n));
const newToken = () => b64url(rnd(32));
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const sha = async (t) => hex(await crypto.subtle.digest('SHA-256', te.encode(String(t))));
function eq(a, b) { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; }
const now = () => Date.now();

/* ---------- passwords ---------- */
async function pbkdf2(pw, salt, iter) {
  const k = await crypto.subtle.importKey('raw', te.encode(String(pw).normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter }, k, 256));
}
async function hashPw(pw) { const salt = rnd(16); return `p2$${PBKDF2_ITER}$${b64(salt)}$${b64(await pbkdf2(pw, salt, PBKDF2_ITER))}`; }
async function checkPw(pw, stored) {
  const [v, it, s, h] = String(stored).split('$');
  if (v !== 'p2' || !s || !h) return false;
  return eq(await pbkdf2(String(pw).slice(0, 200), unb64(s), +it), unb64(h));
}
let DUMMY = null;
const dummyHash = async () => DUMMY || (DUMMY = await hashPw(b64(rnd(12))));

/* ---------- encryption of two-step secrets ---------- */
async function aesKey(env) {
  const v = env.SECRET_KEY || '';
  if (!/^[0-9a-f]{64}$/i.test(v)) throw new Error('SECRET_KEY must be 64 hex characters');
  return crypto.subtle.importKey('raw', Uint8Array.from(v.match(/../g).map((x) => parseInt(x, 16))), 'AES-GCM', false, ['encrypt', 'decrypt']);
}
async function enc(env, txt) { const iv = rnd(12); const e = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aesKey(env), te.encode(txt)); return `g2.${b64(iv)}.${b64(new Uint8Array(e))}`; }
async function dec(env, s) { const [v, iv, e] = String(s).split('.'); if (v !== 'g2') throw new Error('bad'); return new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(iv) }, await aesKey(env), unb64(e))); }

/* ---------- TOTP (RFC 6238, SHA-1, 6 digits, 30 s) ---------- */
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const b32enc = (buf) => { let bits = 0, val = 0, out = ''; for (const b of buf) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } } if (bits) out += B32[(val << (5 - bits)) & 31]; return out; };
const b32dec = (s) => { let bits = 0, val = 0; const out = []; for (const c of s) { const i = B32.indexOf(c); if (i < 0) continue; val = (val << 5) | i; bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } } return new Uint8Array(out); };
async function totpAt(secret, step) {
  const k = await crypto.subtle.importKey('raw', b32dec(secret), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const msg = new Uint8Array(8); let x = step; for (let i = 7; i >= 0; i--) { msg[i] = x & 255; x = Math.floor(x / 256); }
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', k, msg)), o = h[19] & 15;
  return String((((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) % 1e6).padStart(6, '0');
}
async function totpCheck(secret, code, lastStep) {
  if (!/^\d{6}$/.test(code)) return 0;
  const n = Math.floor(now() / 30000);
  for (const s of [n, n - 1, n + 1]) { if (s <= lastStep) continue; if (eq(te.encode(await totpAt(secret, s)), te.encode(code))) return s; }
  return 0;
}
const recoveryCodes = () => Array.from({ length: 10 }, () => { const r = hex(rnd(5)); return r.slice(0, 5) + '-' + r.slice(5); });

/* ---------- input rules ---------- */
const EMAIL_RE = /^[^\s@<>()[\]\\,;:"]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;
const COMMON = new Set(['password', 'password1', 'password123', '1234567890', '12345678910', 'qwertyuiop', 'iloveyou12', 'letmein123', 'welcome123', 'admin12345', 'kalimech123', 'kalimech12', 'qwerty1234', '1q2w3e4r5t', 'abcdefghij', '0123456789', '1111111111', 'passw0rd12', 'football12', 'baseball12', 'dragon1234', 'sifre12345', 'parola1234']);
function pwProblem(pw, email) {
  if (typeof pw !== 'string') return 'Enter a password.';
  if (pw.length < 10) return 'Use at least 10 characters.';
  if (pw.length > 200) return 'Use at most 200 characters.';
  const lower = pw.toLowerCase(), local = String(email || '').split('@')[0].toLowerCase();
  if (COMMON.has(lower) || /^(.)\1+$/.test(pw)) return 'That password is too common. Pick another.';
  if (local.length >= 4 && lower.includes(local)) return "Don't use your email name in the password.";
  return null;
}
const normEmail = (e) => String(e || '').trim().toLowerCase();
const langOf = (l) => LANGS.includes(l) ? l : 'en';
const cleanName = (s) => String(s || '').replace(/[\u0000-\u001f\u007f<>]/g, '').trim().slice(0, 80);
const PART_RE = /^[a-z]{2,20}$/, SETUP_RE = /^[a-z0-9.p-]{0,600}$/i;
function cleanBom(b) {
  if (!Array.isArray(b) || b.length > 80) return null;
  const out = [];
  for (const r of b) { if (!Array.isArray(r) || r.length > 8) return null; out.push(r.map((c) => (typeof c === 'number' && isFinite(c)) ? c : String(c).replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 200))); }
  const s = JSON.stringify(out); return s.length > 20000 ? null : s;
}
const intId = (v) => (Number.isInteger(v) && v > 0 && v < 2 ** 31) ? v : null;

/* ---------- rate limits in D1 ---------- */
async function limited(env, key, max, windowMs) {
  // keyed hash: the table never holds an IP or email that could be recovered by brute force
  const t = now(), k = await sha((env.SECRET_KEY || '') + '|rl|' + key);
  const r = await env.DB.prepare(`INSERT INTO rl(k,n,reset) VALUES(?1,1,?2) ON CONFLICT(k) DO UPDATE SET
     n=CASE WHEN rl.reset<?3 THEN 1 ELSE rl.n+1 END, reset=CASE WHEN rl.reset<?3 THEN ?2 ELSE rl.reset END RETURNING n`).bind(k, t + windowMs, t).first();
  return r.n > max;
}

/* ---------- email (5 languages) ---------- */
const M = {
  en: { verify: ['Confirm your KaliMech email', (v) => `Hi,\n\nConfirm your email to finish creating your KaliMech account:\n${v.link}\n\nThe link works for 24 hours. If you didn't sign up, ignore this email and no account will be created.`],
    exists: ['Someone tried to sign up with your email', (v) => `Hi,\n\nSomeone (maybe you) tried to create a KaliMech account with this email, but you already have one.\n\nLog in: ${v.login}\nForgot your password? ${v.forgot}\n\nIf this wasn't you, you can ignore this email.`],
    reset: ['Reset your KaliMech password', (v) => `Hi,\n\nUse this link to choose a new password:\n${v.link}\n\nIt works once, for 1 hour. If you didn't ask for this, ignore this email; your password stays the same.`],
    changed: ['Your KaliMech password was changed', (v) => `Hi,\n\nYour KaliMech password was just changed and other devices were logged out.\nIf this wasn't you, reset it now: ${v.forgot}`],
    deleted: ['Your KaliMech account was deleted', () => 'Hi,\n\nYour KaliMech account and its data have been deleted. Thanks for using KaliMech.'],
    newdev: ['New log-in to your KaliMech account', (v) => `Hi,\n\nYour account was just used to log in on a new device:\n${v.device}\n${v.when}\n\nIf this was you, there's nothing to do.\nIf not, change your password now (${v.forgot}) and use "Log out of other devices" on your Account page.`],
    tfaon: ['Two-step login is on', () => "Hi,\n\nTwo-step login was turned on for your KaliMech account. Keep your recovery codes somewhere safe.\nIf this wasn't you, reset your password and contact us."],
    tfaoff: ['Two-step login was turned off', (v) => `Hi,\n\nTwo-step login was turned off for your KaliMech account.\nIf this wasn't you, reset your password now: ${v.forgot}`] },
  tr: { verify: ['KaliMech e-postanızı onaylayın', (v) => `Merhaba,\n\nKaliMech hesabınızı oluşturmayı tamamlamak için e-postanızı onaylayın:\n${v.link}\n\nBağlantı 24 saat geçerlidir. Kaydolmadıysanız bu e-postayı yok sayın; hesap oluşturulmaz.`],
    exists: ['Birisi e-postanızla kaydolmaya çalıştı', (v) => `Merhaba,\n\nBirisi (belki siz) bu e-postayla bir KaliMech hesabı oluşturmaya çalıştı, ancak zaten bir hesabınız var.\n\nGiriş yapın: ${v.login}\nŞifrenizi mi unuttunuz? ${v.forgot}\n\nBu siz değilseniz bu e-postayı yok sayabilirsiniz.`],
    reset: ['KaliMech şifrenizi sıfırlayın', (v) => `Merhaba,\n\nYeni bir şifre belirlemek için bu bağlantıyı kullanın:\n${v.link}\n\nBağlantı bir kez ve 1 saat boyunca çalışır. Bunu siz istemediyseniz bu e-postayı yok sayın; şifreniz değişmez.`],
    changed: ['KaliMech şifreniz değiştirildi', (v) => `Merhaba,\n\nKaliMech şifreniz az önce değiştirildi ve diğer cihazlardaki oturumlar kapatıldı.\nBu siz değilseniz şimdi sıfırlayın: ${v.forgot}`],
    deleted: ['KaliMech hesabınız silindi', () => "Merhaba,\n\nKaliMech hesabınız ve verileri silindi. KaliMech'i kullandığınız için teşekkürler."],
    newdev: ['KaliMech hesabınıza yeni giriş', (v) => `Merhaba,\n\nHesabınızla yeni bir cihazdan giriş yapıldı:\n${v.device}\n${v.when}\n\nBu sizseniz yapmanız gereken bir şey yok.\nDeğilseniz şifrenizi hemen değiştirin (${v.forgot}) ve Hesap sayfanızda "Diğer cihazlardan çıkış yap"ı kullanın.`],
    tfaon: ['İki adımlı giriş açıldı', () => 'Merhaba,\n\nKaliMech hesabınız için iki adımlı giriş açıldı. Kurtarma kodlarınızı güvenli bir yerde saklayın.\nBu siz değilseniz şifrenizi sıfırlayın ve bize ulaşın.'],
    tfaoff: ['İki adımlı giriş kapatıldı', (v) => `Merhaba,\n\nKaliMech hesabınız için iki adımlı giriş kapatıldı.\nBu siz değilseniz şifrenizi hemen sıfırlayın: ${v.forgot}`] },
  es: { verify: ['Confirma tu correo de KaliMech', (v) => `Hola:\n\nConfirma tu correo para terminar de crear tu cuenta de KaliMech:\n${v.link}\n\nEl enlace funciona durante 24 horas. Si no te registraste, ignora este correo y no se creará ninguna cuenta.`],
    exists: ['Alguien intentó registrarse con tu correo', (v) => `Hola:\n\nAlguien (quizá tú) intentó crear una cuenta de KaliMech con este correo, pero ya tienes una.\n\nIniciar sesión: ${v.login}\n¿Olvidaste tu contraseña? ${v.forgot}\n\nSi no fuiste tú, puedes ignorar este correo.`],
    reset: ['Restablece tu contraseña de KaliMech', (v) => `Hola:\n\nUsa este enlace para elegir una contraseña nueva:\n${v.link}\n\nFunciona una sola vez, durante 1 hora. Si no lo pediste, ignora este correo; tu contraseña no cambia.`],
    changed: ['Se cambió tu contraseña de KaliMech', (v) => `Hola:\n\nTu contraseña de KaliMech se acaba de cambiar y se cerró la sesión en los demás dispositivos.\nSi no fuiste tú, restablécela ahora: ${v.forgot}`],
    deleted: ['Se eliminó tu cuenta de KaliMech', () => 'Hola:\n\nTu cuenta de KaliMech y sus datos se han eliminado. Gracias por usar KaliMech.'],
    newdev: ['Nuevo inicio de sesión en tu cuenta de KaliMech', (v) => `Hola:\n\nSe acaba de iniciar sesión con tu cuenta en un dispositivo nuevo:\n${v.device}\n${v.when}\n\nSi fuiste tú, no tienes que hacer nada.\nSi no, cambia tu contraseña ahora (${v.forgot}) y usa "Cerrar sesión en otros dispositivos" en tu página de cuenta.`],
    tfaon: ['El inicio de sesión en dos pasos está activado', () => 'Hola:\n\nSe activó el inicio de sesión en dos pasos en tu cuenta de KaliMech. Guarda tus códigos de recuperación en un lugar seguro.\nSi no fuiste tú, restablece tu contraseña y contáctanos.'],
    tfaoff: ['Se desactivó el inicio de sesión en dos pasos', (v) => `Hola:\n\nSe desactivó el inicio de sesión en dos pasos en tu cuenta de KaliMech.\nSi no fuiste tú, restablece tu contraseña ahora: ${v.forgot}`] },
  zh: { verify: ['确认你的 KaliMech 邮箱', (v) => `你好，\n\n请确认你的邮箱，完成 KaliMech 账户的创建：\n${v.link}\n\n链接 24 小时内有效。如果不是你注册的，请忽略此邮件，账户不会被创建。`],
    exists: ['有人尝试用你的邮箱注册', (v) => `你好，\n\n有人（可能是你）尝试用此邮箱创建 KaliMech 账户，但你已经有一个账户了。\n\n登录：${v.login}\n忘记密码？${v.forgot}\n\n如果不是你，可以忽略此邮件。`],
    reset: ['重置你的 KaliMech 密码', (v) => `你好，\n\n使用此链接设置新密码：\n${v.link}\n\n链接只能使用一次，1 小时内有效。如果不是你申请的，请忽略此邮件，你的密码不会改变。`],
    changed: ['你的 KaliMech 密码已更改', (v) => `你好，\n\n你的 KaliMech 密码刚刚被更改，其他设备已退出登录。\n如果不是你本人操作，请立即重置：${v.forgot}`],
    deleted: ['你的 KaliMech 账户已删除', () => '你好，\n\n你的 KaliMech 账户及其数据已被删除。感谢使用 KaliMech。'],
    newdev: ['你的 KaliMech 账户有新的登录', (v) => `你好，\n\n你的账户刚刚在一台新设备上登录：\n${v.device}\n${v.when}\n\n如果是你本人，无需任何操作。\n如果不是，请立即更改密码（${v.forgot}），并在账户页面使用“退出其他设备”。`],
    tfaon: ['两步登录已开启', () => '你好，\n\n你的 KaliMech 账户已开启两步登录。请把恢复码保存在安全的地方。\n如果不是你本人操作，请重置密码并联系我们。'],
    tfaoff: ['两步登录已关闭', (v) => `你好，\n\n你的 KaliMech 账户已关闭两步登录。\n如果不是你本人操作，请立即重置密码：${v.forgot}`] },
  it: { verify: ['Conferma la tua email KaliMech', (v) => `Ciao,\n\nConferma la tua email per completare la creazione del tuo account KaliMech:\n${v.link}\n\nIl link funziona per 24 ore. Se non ti sei registrato, ignora questa email e nessun account verrà creato.`],
    exists: ['Qualcuno ha provato a registrarsi con la tua email', (v) => `Ciao,\n\nQualcuno (forse tu) ha provato a creare un account KaliMech con questa email, ma ne hai già uno.\n\nAccedi: ${v.login}\nPassword dimenticata? ${v.forgot}\n\nSe non sei stato tu, puoi ignorare questa email.`],
    reset: ['Reimposta la password di KaliMech', (v) => `Ciao,\n\nUsa questo link per scegliere una nuova password:\n${v.link}\n\nFunziona una sola volta, per 1 ora. Se non l'hai chiesto tu, ignora questa email; la password resta la stessa.`],
    changed: ['La password di KaliMech è stata cambiata', (v) => `Ciao,\n\nLa tua password di KaliMech è appena stata cambiata ed è stato effettuato il logout dagli altri dispositivi.\nSe non sei stato tu, reimpostala subito: ${v.forgot}`],
    deleted: ['Il tuo account KaliMech è stato eliminato', () => 'Ciao,\n\nIl tuo account KaliMech e i suoi dati sono stati eliminati. Grazie per aver usato KaliMech.'],
    newdev: ['Nuovo accesso al tuo account KaliMech', (v) => `Ciao,\n\nIl tuo account è appena stato usato per accedere da un nuovo dispositivo:\n${v.device}\n${v.when}\n\nSe sei stato tu, non devi fare nulla.\nAltrimenti cambia subito la password (${v.forgot}) e usa "Esci dagli altri dispositivi" nella pagina Account.`],
    tfaon: ["L'accesso in due passaggi è attivo", () => "Ciao,\n\nÈ stato attivato l'accesso in due passaggi per il tuo account KaliMech. Conserva i codici di recupero in un posto sicuro.\nSe non sei stato tu, reimposta la password e contattaci."],
    tfaoff: ["L'accesso in due passaggi è stato disattivato", (v) => `Ciao,\n\nL'accesso in due passaggi è stato disattivato per il tuo account KaliMech.\nSe non sei stato tu, reimposta subito la password: ${v.forgot}`] },
};
async function sendMail(env, to, lang, key, vars = {}) {
  const base = env.BASE_URL.replace(/\/$/, '');
  const T = (M[langOf(lang)] || M.en)[key] || M.en[key];
  const subject = T[0], text = T[1]({ login: `${base}/#login`, forgot: `${base}/#forgot`, ...vars }) + '\n\nKaliMech';
  if (!env.RESEND_API_KEY) {
    if (env.ENVIRONMENT === 'production') { console.warn('Email not sent: RESEND_API_KEY missing'); return; }
    console.log(`\n--- email (dev only, not sent) ---\nTo: ${to}\nSubject: ${subject}\n\n${text}\n---\n`); return;
  }
  try {
    const r = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ from: env.MAIL_FROM, to: [to], subject, text, ...(env.CONTACT_EMAIL ? { reply_to: env.CONTACT_EMAIL } : {}) }) });
    if (!r.ok) await alert(env, 'email', `Email provider answered ${r.status}`);
  } catch (e) { await alert(env, 'email', e.message); }
}

/* ---------- alerts (optional webhook) ---------- */
async function alert(env, kind, msg) {
  console.error(`[alert:${kind}] ${msg}`);
  if (!env.ALERT_WEBHOOK_URL) return;
  try { if (await limited(env, 'alert:' + kind, 1, 10 * 60e3)) return; } catch { /* ignore */ }
  const text = `KaliMech ${kind}: ${String(msg).slice(0, 500)}`;
  await fetch(env.ALERT_WEBHOOK_URL, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text, content: text }) }).catch(() => {});
}

/* ---------- http helpers ---------- */
const secure = (env) => env.BASE_URL.startsWith('https://');
const cookieName = (env, n) => (secure(env) ? '__Host-' : '') + n;
function cookies(req) { const o = {}; for (const p of String(req.headers.get('cookie') || '').split(';')) { const i = p.indexOf('='); if (i > 0) o[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim()); } return o; }
function cookieStr(env, name, value, maxAgeS) { return [`${cookieName(env, name)}=${value}`, 'Path=/', 'HttpOnly', 'SameSite=Lax', `Max-Age=${maxAgeS}`, ...(secure(env) ? ['Secure'] : [])].join('; '); }
const BASE_HEADERS = {
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'strict-origin-when-cross-origin', 'X-Frame-Options': 'DENY',
  'Cross-Origin-Opener-Policy': 'same-origin', 'Cross-Origin-Resource-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()',
};
function withHeaders(env, h, extra) { for (const [k, v] of Object.entries(BASE_HEADERS)) h.set(k, v); if (secure(env)) h.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains'); if (extra) for (const [k, v] of Object.entries(extra)) h.set(k, v); return h; }
function json(env, code, obj, setCookies = [], extra) {
  const h = withHeaders(env, new Headers(), { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'", ...extra });
  for (const c of setCookies) h.append('Set-Cookie', c);
  return new Response(JSON.stringify(obj), { status: code, headers: h });
}
async function readJson(req) {
  if (!/^application\/json\b/i.test(req.headers.get('content-type') || '')) throw Object.assign(new Error('json'), { code: 415 });
  const len = +(req.headers.get('content-length') || 0); if (len > 64 * 1024) throw Object.assign(new Error('big'), { code: 413 });
  const buf = await req.arrayBuffer(); if (buf.byteLength > 64 * 1024) throw Object.assign(new Error('big'), { code: 413 });
  let v; try { v = JSON.parse(new TextDecoder().decode(buf) || '{}'); } catch { throw Object.assign(new Error('bad'), { code: 400 }); }
  return v && typeof v === 'object' && !Array.isArray(v) ? v : {};
}
function deviceName(req) {
  const ua = String(req.headers.get('user-agent') || '');
  const b = /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera' : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : 'Browser';
  const o = /iPhone|iPad/.test(ua) ? 'iOS' : /Android/.test(ua) ? 'Android' : /Windows/.test(ua) ? 'Windows' : /Mac OS X/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : 'unknown system';
  return `${b} on ${o}`;
}

/* ---------- request context ---------- */
class Ctx {
  constructor(req, env, ctx) { this.req = req; this.env = env; this.ctx = ctx; this.db = env.DB; this.set = []; this.ip = req.headers.get('cf-connecting-ip') || 'local'; }
  later(p) { this.ctx.waitUntil(p.catch((e) => console.error(e))); }
  mail(...a) { this.later(sendMail(this.env, ...a)); }
  out(code, obj) { return json(this.env, code, obj, this.set); }
  lim(key, max, ms) { return limited(this.env, key, max, ms); }
  async session() {
    if (this._s !== undefined) return this._s;
    const t = cookies(this.req)[cookieName(this.env, 'km_session')];
    if (!t || t.length > 100) return (this._s = null);
    const s = await this.db.prepare('SELECT s.*, u.email, u.verified_at, u.terms_version, u.marketing_opt_in, u.lang, u.totp_enc FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?').bind(await sha(t), now()).first();
    if (s && (!s.last_seen || now() - s.last_seen > 5 * 60e3)) this.later(this.db.prepare('UPDATE sessions SET last_seen=? WHERE token_hash=?').bind(now(), s.token_hash).run());
    return (this._s = s || null);
  }
  async need() { const s = await this.session(); if (!s) { this.fail = this.out(401, { error: 'Log in first.' }); return null; } return s; }
  async start(user) {
    const t = newToken(), n = now(), th = await sha(t);
    await this.db.batch([
      this.db.prepare('INSERT INTO sessions(token_hash,user_id,created_at,expires_at,device,last_seen) VALUES(?,?,?,?,?,?)').bind(th, user.id, n, n + SESSION_DAYS * 864e5, deviceName(this.req), n),
      this.db.prepare('UPDATE users SET last_login_at=? WHERE id=?').bind(n, user.id),
    ]);
    this.set.push(cookieStr(this.env, 'km_session', t, SESSION_DAYS * 86400));
    let dev = cookies(this.req)[cookieName(this.env, 'km_device')];
    if (!dev || !/^[A-Za-z0-9_-]{40,50}$/.test(dev)) { dev = newToken(); this.set.push(cookieStr(this.env, 'km_device', dev, 2 * 365 * 86400)); }
    const dh = await sha(dev);
    const known = await this.db.prepare('SELECT 1 AS k FROM devices WHERE user_id=? AND device_hash=?').bind(user.id, dh).first();
    const count = (await this.db.prepare('SELECT COUNT(*) AS n FROM devices WHERE user_id=?').bind(user.id).first()).n;
    if (!known) {
      await this.db.prepare('INSERT OR IGNORE INTO devices(user_id,device_hash,first_seen) VALUES(?,?,?)').bind(user.id, dh, n).run();
      if (count > 0) this.mail(user.email, user.lang, 'newdev', { device: deviceName(this.req), when: new Date(n).toUTCString() });
    }
    return th;
  }
  async meAfter(th) { return me(await this.db.prepare('SELECT s.*, u.email, u.verified_at, u.terms_version, u.marketing_opt_in, u.lang, u.totp_enc FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?').bind(th).first()); }
}
const me = (s) => s ? { email: s.email, verified: !!s.verified_at, termsCurrent: s.terms_version === POLICY_VERSION, policyVersion: POLICY_VERSION, marketing: !!s.marketing_opt_in, lang: s.lang, twoStep: !!s.totp_enc } : null;
const OK = { ok: true };
const user = (c, id) => c.db.prepare('SELECT * FROM users WHERE id=?').bind(id).first();
const userByEmail = (c, e) => c.db.prepare('SELECT * FROM users WHERE email=?').bind(e).first();
async function newTicket(c, uid) { const t = newToken(); await c.db.prepare('INSERT INTO tickets(hash,uid,exp,tries) VALUES(?,?,?,0)').bind(await sha(t), uid, now() + 5 * 60e3).run(); return t; }

/* ---------- API ---------- */
const api = {
  'GET /api/me': async (c) => c.out(200, { user: me(await c.session()), policyVersion: POLICY_VERSION }),

  'POST /api/signup': async (c, b) => {
    if (await c.lim('su:' + c.ip, 10, 3600e3)) return c.out(429, { error: 'Too many sign-ups from here. Try again in an hour.' });
    const email = normEmail(b.email), lang = langOf(b.lang);
    if (!EMAIL_RE.test(email) || email.length > 254) return c.out(400, { error: 'Enter a valid email address.', field: 'email' });
    const bad = pwProblem(b.password, email); if (bad) return c.out(400, { error: bad, field: 'password' });
    if (b.acceptTerms !== true) return c.out(400, { error: 'Please accept the Terms of service and the Privacy policy.', field: 'terms' });
    if (b.ageOk !== true) return c.out(400, { error: 'You need to be at least 16 to make an account.', field: 'age' });
    const h = await hashPw(b.password); // same work on every path
    if (await c.lim('mail:' + email, 5, 3600e3)) return c.out(200, OK);
    const ex = await userByEmail(c, email);
    if (ex) { c.mail(email, ex.lang, 'exists'); return c.out(200, OK); }
    if ((await c.db.prepare('SELECT COUNT(*) AS n FROM pending WHERE email=?').bind(email).first()).n >= 5) return c.out(200, OK);
    const t = newToken(), n = now();
    await c.db.prepare('INSERT INTO pending(token_hash,email,pw_hash,terms_version,terms_accepted_at,marketing_opt_in,expires_at,lang) VALUES(?,?,?,?,?,?,?,?)').bind(await sha(t), email, h, POLICY_VERSION, n, b.marketing === true ? 1 : 0, n + 24 * 3600e3, lang).run();
    c.mail(email, lang, 'verify', { link: `${c.env.BASE_URL.replace(/\/$/, '')}/#verify=${t}` });
    return c.out(200, OK);
  },

  'POST /api/verify': async (c, b) => {
    if (await c.lim('vf:' + c.ip, 30, 3600e3)) return c.out(429, { error: 'Too many tries. Try again later.' });
    const p = typeof b.token === 'string' && b.token.length < 100 ? await c.db.prepare('DELETE FROM pending WHERE token_hash=? AND expires_at>? RETURNING *').bind(await sha(b.token), now()).first() : null;
    if (!p) return c.out(400, { error: 'This link is wrong, already used or expired. Sign up again or log in.' });
    if (await userByEmail(c, p.email)) { await c.db.prepare('DELETE FROM pending WHERE email=?').bind(p.email).run(); return c.out(400, { error: 'This email already has an account. Log in instead.' }); }
    const n = now();
    const r = await c.db.prepare('INSERT INTO users(email,pw_hash,created_at,terms_version,terms_accepted_at,marketing_opt_in,verified_at,lang) VALUES(?,?,?,?,?,?,?,?) RETURNING id').bind(p.email, p.pw_hash, n, p.terms_version, p.terms_accepted_at, p.marketing_opt_in, n, p.lang).first();
    await c.db.prepare('DELETE FROM pending WHERE email=?').bind(p.email).run();
    const th = await c.start(await user(c, r.id));
    return c.out(200, { ok: true, user: await c.meAfter(th) });
  },

  'POST /api/login': async (c, b) => {
    const email = normEmail(b.email);
    if (await c.lim('li:' + c.ip, 30, 15 * 60e3) || await c.lim('lie:' + email + '|' + c.ip, 10, 15 * 60e3) || await c.lim('lieall:' + email, 100, 3600e3))
      return c.out(429, { error: 'Too many attempts. Wait 15 minutes, or reset your password.' });
    const u = EMAIL_RE.test(email) ? await userByEmail(c, email) : null;
    const ok = await checkPw(typeof b.password === 'string' ? b.password : '', u ? u.pw_hash : await dummyHash());
    if (!u || !ok) return c.out(401, { error: 'Email or password is wrong.' });
    if (u.totp_enc) return c.out(200, { twoStep: true, ticket: await newTicket(c, u.id) });
    const th = await c.start(u);
    return c.out(200, { ok: true, user: await c.meAfter(th) });
  },

  'POST /api/login/two-step': async (c, b) => {
    if (await c.lim('l2:' + c.ip, 30, 15 * 60e3)) return c.out(429, { error: 'Too many attempts. Wait 15 minutes.' });
    const k = typeof b.ticket === 'string' && b.ticket.length < 100 ? await sha(b.ticket) : '';
    const tk = k && await c.db.prepare('UPDATE tickets SET tries=tries+1 WHERE hash=? AND exp>? RETURNING uid,tries').bind(k, now()).first();
    if (!tk) return c.out(400, { error: 'This log-in has expired. Start again.' });
    if (tk.tries > 5) { await c.db.prepare('DELETE FROM tickets WHERE hash=?').bind(k).run(); return c.out(429, { error: 'Too many wrong codes. Start again.' }); }
    const u = await user(c, tk.uid);
    if (!u || !u.totp_enc) return c.out(400, { error: 'This log-in has expired. Start again.' });
    const code = String(b.code || '').replace(/\s+/g, '').toLowerCase();
    let ok = false;
    const step = await totpCheck(await dec(c.env, u.totp_enc), code, u.totp_last_step);
    if (step && (await c.db.prepare('UPDATE users SET totp_last_step=? WHERE id=? AND totp_last_step<?').bind(step, u.id, step).run()).meta.changes) ok = true;
    if (!ok && /^[0-9a-f]{5}-?[0-9a-f]{5}$/.test(code)) {
      const want = await sha(code.replace('-', '').replace(/^(.{5})/, '$1-'));
      const list = JSON.parse(u.recovery || '[]'), i = list.indexOf(want);
      if (i >= 0) { list.splice(i, 1); await c.db.prepare('UPDATE users SET recovery=? WHERE id=?').bind(JSON.stringify(list), u.id).run(); ok = true; }
    }
    if (!ok) return c.out(400, { error: 'That code is wrong. Try the newest code from your app.' });
    await c.db.prepare('DELETE FROM tickets WHERE hash=?').bind(k).run();
    const th = await c.start(u);
    return c.out(200, { ok: true, user: await c.meAfter(th) });
  },

  'POST /api/logout': async (c) => {
    const t = cookies(c.req)[cookieName(c.env, 'km_session')];
    if (t) await c.db.prepare('DELETE FROM sessions WHERE token_hash=?').bind(await sha(t)).run();
    c.set.push(cookieStr(c.env, 'km_session', '', 0));
    return c.out(200, OK);
  },
  'POST /api/logout-others': async (c) => { const s = await c.need(); if (!s) return c.fail; await c.db.prepare('DELETE FROM sessions WHERE user_id=? AND token_hash<>?').bind(s.user_id, s.token_hash).run(); return c.out(200, OK); },
  'GET /api/sessions': async (c) => {
    const s = await c.need(); if (!s) return c.fail;
    const r = await c.db.prepare('SELECT rowid AS id, token_hash, device, created_at, last_seen FROM sessions WHERE user_id=? AND expires_at>? ORDER BY COALESCE(last_seen,created_at) DESC').bind(s.user_id, now()).all();
    return c.out(200, { sessions: r.results.map((x) => ({ id: x.id, device: x.device || 'Unknown device', started: x.created_at, lastSeen: x.last_seen || x.created_at, current: x.token_hash === s.token_hash })) });
  },
  'POST /api/sessions/end': async (c, b) => { const s = await c.need(); if (!s) return c.fail; const id = intId(b.id); if (!id) return c.out(400, { error: 'Bad request.' }); await c.db.prepare('DELETE FROM sessions WHERE rowid=? AND user_id=?').bind(id, s.user_id).run(); return c.out(200, OK); },

  'POST /api/forgot': async (c, b) => {
    const email = normEmail(b.email);
    if (await c.lim('fg:' + c.ip, 10, 3600e3)) return c.out(429, { error: 'Too many requests. Try again in an hour.' });
    const u = EMAIL_RE.test(email) ? await userByEmail(c, email) : null;
    if (u && !(await c.lim('fge:' + email, 3, 3600e3))) {
      const t = newToken();
      await c.db.batch([c.db.prepare("DELETE FROM tokens WHERE user_id=? AND kind='reset'").bind(u.id), c.db.prepare("INSERT INTO tokens(token_hash,user_id,kind,expires_at) VALUES(?,?,'reset',?)").bind(await sha(t), u.id, now() + 3600e3)]);
      c.mail(u.email, u.lang, 'reset', { link: `${c.env.BASE_URL.replace(/\/$/, '')}/#reset=${t}` });
    }
    return c.out(200, OK);
  },
  'POST /api/reset': async (c, b) => {
    if (await c.lim('rs:' + c.ip, 20, 3600e3)) return c.out(429, { error: 'Too many tries. Try again later.' });
    if (typeof b.token !== 'string' || b.token.length > 100) return c.out(400, { error: 'This link is wrong or has expired.' });
    const th = await sha(b.token);
    const peek = await c.db.prepare("SELECT t.user_id, u.email FROM tokens t JOIN users u ON u.id=t.user_id WHERE t.token_hash=? AND t.kind='reset' AND t.expires_at>?").bind(th, now()).first();
    if (!peek) return c.out(400, { error: 'This link is wrong or has expired. Ask for a new one.' });
    const bad = pwProblem(b.password, peek.email); if (bad) return c.out(400, { error: bad, field: 'password' });
    const r = await c.db.prepare("DELETE FROM tokens WHERE token_hash=? AND kind='reset' AND expires_at>? RETURNING user_id").bind(th, now()).first();
    if (!r) return c.out(400, { error: 'This link is wrong or has expired.' });
    await c.db.batch([c.db.prepare('UPDATE users SET pw_hash=? WHERE id=?').bind(await hashPw(b.password), r.user_id), c.db.prepare('DELETE FROM sessions WHERE user_id=?').bind(r.user_id)]);
    const u = await user(c, r.user_id);
    c.mail(u.email, u.lang, 'changed');
    if (u.totp_enc) return c.out(200, { twoStep: true, ticket: await newTicket(c, u.id) });
    const s = await c.start(u);
    return c.out(200, { ok: true, user: await c.meAfter(s) });
  },
  'POST /api/change-password': async (c, b) => {
    const s = await c.need(); if (!s) return c.fail;
    if (await c.lim('cp:' + s.user_id, 10, 3600e3)) return c.out(429, { error: 'Too many tries. Try again later.' });
    const u = await user(c, s.user_id);
    if (!(await checkPw(String(b.current || ''), u.pw_hash))) return c.out(400, { error: 'Your current password is wrong.', field: 'current' });
    const bad = pwProblem(b.password, u.email); if (bad) return c.out(400, { error: bad, field: 'password' });
    await c.db.batch([c.db.prepare('UPDATE users SET pw_hash=? WHERE id=?').bind(await hashPw(b.password), u.id), c.db.prepare('DELETE FROM sessions WHERE user_id=?').bind(u.id)]);
    await c.start(u);
    c.mail(u.email, u.lang, 'changed');
    return c.out(200, OK);
  },

  'POST /api/two-step/setup': async (c, b) => {
    const s = await c.need(); if (!s) return c.fail;
    if (await c.lim('2s:' + s.user_id, 10, 3600e3)) return c.out(429, { error: 'Too many tries. Try again later.' });
    const u = await user(c, s.user_id);
    if (u.totp_enc) return c.out(400, { error: 'Two-step login is already on.' });
    if (!(await checkPw(String(b.password || ''), u.pw_hash))) return c.out(400, { error: 'Your password is wrong.', field: 'password' });
    const secret = b32enc(rnd(20));
    await c.db.prepare('UPDATE users SET totp_pending_enc=? WHERE id=?').bind(await enc(c.env, secret), u.id).run();
    return c.out(200, { secret, uri: `otpauth://totp/KaliMech:${encodeURIComponent(u.email)}?secret=${secret}&issuer=KaliMech&algorithm=SHA1&digits=6&period=30` });
  },
  'POST /api/two-step/enable': async (c, b) => {
    const s = await c.need(); if (!s) return c.fail;
    if (await c.lim('2e:' + s.user_id, 10, 15 * 60e3)) return c.out(429, { error: 'Too many tries. Wait 15 minutes.' });
    const u = await user(c, s.user_id);
    if (!u.totp_pending_enc) return c.out(400, { error: 'Start the setup again.' });
    const step = await totpCheck(await dec(c.env, u.totp_pending_enc), String(b.code || '').replace(/\s+/g, ''), 0);
    if (!step) return c.out(400, { error: 'That code is wrong. Check the time on your phone and try the newest code.' });
    const codes = recoveryCodes();
    await c.db.batch([
      c.db.prepare('UPDATE users SET totp_enc=totp_pending_enc, totp_pending_enc=NULL, recovery=?, totp_last_step=? WHERE id=?').bind(JSON.stringify(await Promise.all(codes.map(sha))), step, u.id),
      c.db.prepare('DELETE FROM sessions WHERE user_id=? AND token_hash<>?').bind(u.id, s.token_hash),
    ]);
    c.mail(u.email, u.lang, 'tfaon');
    return c.out(200, { ok: true, recoveryCodes: codes });
  },
  'POST /api/two-step/disable': async (c, b) => {
    const s = await c.need(); if (!s) return c.fail;
    if (await c.lim('2d:' + s.user_id, 10, 3600e3)) return c.out(429, { error: 'Too many tries. Try again later.' });
    const u = await user(c, s.user_id);
    if (!u.totp_enc) return c.out(200, OK);
    if (!(await checkPw(String(b.password || ''), u.pw_hash))) return c.out(400, { error: 'Your password is wrong.', field: 'password' });
    await c.db.prepare("UPDATE users SET totp_enc=NULL, totp_pending_enc=NULL, recovery='[]', totp_last_step=0 WHERE id=?").bind(u.id).run();
    c.mail(u.email, u.lang, 'tfaoff');
    return c.out(200, OK);
  },

  'POST /api/accept-terms': async (c) => { const s = await c.need(); if (!s) return c.fail; await c.db.prepare('UPDATE users SET terms_version=?, terms_accepted_at=? WHERE id=?').bind(POLICY_VERSION, now(), s.user_id).run(); c._s = undefined; return c.out(200, { ok: true, user: me(await c.session()) }); },
  'POST /api/marketing': async (c, b) => { const s = await c.need(); if (!s) return c.fail; await c.db.prepare('UPDATE users SET marketing_opt_in=? WHERE id=?').bind(b.on === true ? 1 : 0, s.user_id).run(); c._s = undefined; return c.out(200, { ok: true, user: me(await c.session()) }); },
  'POST /api/lang': async (c, b) => { const s = await c.need(); if (!s) return c.fail; await c.db.prepare('UPDATE users SET lang=? WHERE id=?').bind(langOf(b.lang), s.user_id).run(); return c.out(200, OK); },

  /* saved designs */
  'GET /api/designs': async (c) => { const s = await c.need(); if (!s) return c.fail; const r = await c.db.prepare('SELECT id,name,part,setup,bom,created_at,updated_at FROM designs WHERE user_id=? ORDER BY updated_at DESC').bind(s.user_id).all(); return c.out(200, { designs: r.results.map((d) => ({ ...d, bom: JSON.parse(d.bom || '[]') })) }); },
  'POST /api/designs/save': async (c, b) => {
    const s = await c.need(); if (!s) return c.fail;
    if (await c.lim('ds:' + s.user_id, 120, 3600e3)) return c.out(429, { error: 'Too many saves. Try again later.' });
    const name = cleanName(b.name), part = String(b.part || ''), setup = String(b.setup || ''), bom = cleanBom(b.bom || []);
    if (!name) return c.out(400, { error: 'Give the design a name.', field: 'name' });
    if (!PART_RE.test(part) || !SETUP_RE.test(setup) || bom === null) return c.out(400, { error: 'Bad request.' });
    const n = now(), id = intId(b.id);
    if (id) { const r = await c.db.prepare('UPDATE designs SET name=?, setup=?, bom=?, updated_at=? WHERE id=? AND user_id=?').bind(name, setup, bom, n, id, s.user_id).run(); if (!r.meta.changes) return c.out(404, { error: 'Not found.' }); return c.out(200, { ok: true, id }); }
    if ((await c.db.prepare('SELECT COUNT(*) AS n FROM designs WHERE user_id=?').bind(s.user_id).first()).n >= 200) return c.out(400, { error: 'You can keep up to 200 designs. Delete some first.' });
    const r = await c.db.prepare('INSERT INTO designs(user_id,name,part,setup,bom,created_at,updated_at) VALUES(?,?,?,?,?,?,?) RETURNING id').bind(s.user_id, name, part, setup, bom, n, n).first();
    return c.out(200, { ok: true, id: r.id });
  },
  'POST /api/designs/rename': async (c, b) => { const s = await c.need(); if (!s) return c.fail; const id = intId(b.id), name = cleanName(b.name); if (!id || !name) return c.out(400, { error: 'Give the design a name.' }); await c.db.prepare('UPDATE designs SET name=?, updated_at=? WHERE id=? AND user_id=?').bind(name, now(), id, s.user_id).run(); return c.out(200, OK); },
  'POST /api/designs/delete': async (c, b) => { const s = await c.need(); if (!s) return c.fail; const id = intId(b.id); if (!id) return c.out(400, { error: 'Bad request.' }); await c.db.prepare('DELETE FROM designs WHERE id=? AND user_id=?').bind(id, s.user_id).run(); return c.out(200, OK); },

  /* download history */
  'GET /api/downloads': async (c) => { const s = await c.need(); if (!s) return c.fail; const r = await c.db.prepare('SELECT part,setup,file,at FROM downloads WHERE user_id=? ORDER BY at DESC LIMIT 300').bind(s.user_id).all(); return c.out(200, { downloads: r.results }); },
  'POST /api/downloads/add': async (c, b) => {
    const s = await c.need(); if (!s) return c.fail;
    if (await c.lim('dl:' + s.user_id, 300, 3600e3)) return c.out(200, OK);
    const part = String(b.part || ''), setup = String(b.setup || ''), file = String(b.file || '').replace(/[^\w.() ×-]/g, '').slice(0, 120);
    if (!PART_RE.test(part) || !SETUP_RE.test(setup) || !file) return c.out(400, { error: 'Bad request.' });
    await c.db.batch([
      c.db.prepare('INSERT INTO downloads(user_id,part,setup,file,at) VALUES(?,?,?,?,?)').bind(s.user_id, part, setup, file, now()),
      c.db.prepare('DELETE FROM downloads WHERE user_id=?1 AND id NOT IN (SELECT id FROM downloads WHERE user_id=?1 ORDER BY at DESC LIMIT 300)').bind(s.user_id),
    ]);
    return c.out(200, OK);
  },
  'POST /api/downloads/clear': async (c) => { const s = await c.need(); if (!s) return c.fail; await c.db.prepare('DELETE FROM downloads WHERE user_id=?').bind(s.user_id).run(); return c.out(200, OK); },

  /* projects */
  'GET /api/projects': async (c) => {
    const s = await c.need(); if (!s) return c.fail;
    const [p, i] = await c.db.batch([c.db.prepare('SELECT id,name,created_at FROM projects WHERE user_id=? ORDER BY created_at DESC').bind(s.user_id), c.db.prepare('SELECT i.project_id, i.design_id, i.qty FROM project_items i JOIN projects p ON p.id=i.project_id WHERE p.user_id=?').bind(s.user_id)]);
    return c.out(200, { projects: p.results.map((x) => ({ ...x, items: i.results.filter((y) => y.project_id === x.id).map((y) => ({ design: y.design_id, qty: y.qty })) })) });
  },
  'POST /api/projects/create': async (c, b) => {
    const s = await c.need(); if (!s) return c.fail;
    const name = cleanName(b.name); if (!name) return c.out(400, { error: 'Give the project a name.', field: 'name' });
    if ((await c.db.prepare('SELECT COUNT(*) AS n FROM projects WHERE user_id=?').bind(s.user_id).first()).n >= 50) return c.out(400, { error: 'You can have up to 50 projects.' });
    const r = await c.db.prepare('INSERT INTO projects(user_id,name,created_at) VALUES(?,?,?) RETURNING id').bind(s.user_id, name, now()).first();
    return c.out(200, { ok: true, id: r.id });
  },
  'POST /api/projects/rename': async (c, b) => { const s = await c.need(); if (!s) return c.fail; const id = intId(b.id), name = cleanName(b.name); if (!id || !name) return c.out(400, { error: 'Give the project a name.' }); await c.db.prepare('UPDATE projects SET name=? WHERE id=? AND user_id=?').bind(name, id, s.user_id).run(); return c.out(200, OK); },
  'POST /api/projects/delete': async (c, b) => { const s = await c.need(); if (!s) return c.fail; const id = intId(b.id); if (!id) return c.out(400, { error: 'Bad request.' }); await c.db.prepare('DELETE FROM projects WHERE id=? AND user_id=?').bind(id, s.user_id).run(); return c.out(200, OK); },
  'POST /api/projects/item': async (c, b) => {
    const s = await c.need(); if (!s) return c.fail;
    const pid = intId(b.project), did = intId(b.design), qty = Number.isInteger(b.qty) ? b.qty : -1;
    if (!pid || !did || qty < 0 || qty > 10000) return c.out(400, { error: 'Bad request.' });
    const [p, d] = await c.db.batch([c.db.prepare('SELECT id FROM projects WHERE id=? AND user_id=?').bind(pid, s.user_id), c.db.prepare('SELECT id FROM designs WHERE id=? AND user_id=?').bind(did, s.user_id)]);
    if (!p.results.length || !d.results.length) return c.out(404, { error: 'Not found.' });
    if (qty === 0) await c.db.prepare('DELETE FROM project_items WHERE project_id=? AND design_id=?').bind(pid, did).run();
    else {
      if ((await c.db.prepare('SELECT COUNT(*) AS n FROM project_items WHERE project_id=?').bind(pid).first()).n >= 100) return c.out(400, { error: 'A project can hold up to 100 designs.' });
      await c.db.prepare('INSERT INTO project_items(project_id,design_id,qty) VALUES(?,?,?) ON CONFLICT(project_id,design_id) DO UPDATE SET qty=excluded.qty').bind(pid, did, qty).run();
    }
    return c.out(200, OK);
  },

  'GET /api/export': async (c) => {
    const s = await c.need(); if (!s) return c.fail;
    const u = await user(c, s.user_id), iso = (t) => t ? new Date(t).toISOString() : null;
    const [ses, des, pro, itm, dls] = await c.db.batch([
      c.db.prepare('SELECT device, created_at, last_seen, expires_at FROM sessions WHERE user_id=? AND expires_at>?').bind(u.id, now()),
      c.db.prepare('SELECT id,name,part,setup,bom,created_at,updated_at FROM designs WHERE user_id=?').bind(u.id),
      c.db.prepare('SELECT id,name,created_at FROM projects WHERE user_id=?').bind(u.id),
      c.db.prepare('SELECT i.project_id,i.design_id,i.qty FROM project_items i JOIN projects p ON p.id=i.project_id WHERE p.user_id=?').bind(u.id),
      c.db.prepare('SELECT part,setup,file,at FROM downloads WHERE user_id=? ORDER BY at DESC').bind(u.id),
    ]);
    return c.out(200, {
      exported_at: new Date().toISOString(),
      account: { email: u.email, language: u.lang, created_at: iso(u.created_at), email_verified_at: iso(u.verified_at), last_login_at: iso(u.last_login_at), terms_version_accepted: u.terms_version, terms_accepted_at: iso(u.terms_accepted_at), product_emails: !!u.marketing_opt_in, two_step_login: !!u.totp_enc },
      sessions: ses.results.map((x) => ({ device: x.device, started: iso(x.created_at), last_seen: iso(x.last_seen), expires: iso(x.expires_at) })),
      designs: des.results.map((d) => ({ id: d.id, name: d.name, part: d.part, setup: d.setup, bill_of_materials: JSON.parse(d.bom || '[]'), created: iso(d.created_at), updated: iso(d.updated_at) })),
      projects: pro.results.map((p) => ({ name: p.name, created: iso(p.created_at), items: itm.results.filter((i) => i.project_id === p.id).map((i) => ({ design_id: i.design_id, qty: i.qty })) })),
      downloads: dls.results.map((d) => ({ part: d.part, setup: d.setup, file: d.file, at: iso(d.at) })),
      note: 'Your password, two-step secret and recovery codes are stored only in protected form and are not exported.',
    });
  },
  'POST /api/delete-account': async (c, b) => {
    const s = await c.need(); if (!s) return c.fail;
    if (await c.lim('del:' + s.user_id, 10, 3600e3)) return c.out(429, { error: 'Too many tries. Try again later.' });
    const u = await user(c, s.user_id);
    if (!(await checkPw(String(b.password || ''), u.pw_hash))) return c.out(400, { error: 'Your password is wrong.', field: 'password' });
    await c.db.prepare('DELETE FROM users WHERE id=?').bind(u.id).run(); // everything else goes with it (ON DELETE CASCADE)
    c.set.push(cookieStr(c.env, 'km_session', '', 0));
    c.mail(u.email, u.lang, 'deleted');
    return c.out(200, OK);
  },
};

/* ---------- pages and files ---------- */
const STATIC = new Map([
  ['/favicon.ico', 'public, max-age=86400'], ['/favicon.svg', 'public, max-age=86400'], ['/favicon-32.png', 'public, max-age=86400'],
  ['/apple-touch-icon.png', 'public, max-age=86400'], ['/favicon-96.png', 'public, max-age=86400'], ['/icon-192.png', 'public, max-age=86400'], ['/icon-512.png', 'public, max-age=86400'],
  ['/sponsors.json', 'public, max-age=300'],
  ['/og-image.png', 'public, max-age=86400'], ['/site.webmanifest', 'public, max-age=86400'], ['/robots.txt', 'public, max-age=3600'], ['/sitemap.xml', 'public, max-age=3600'],
]);
function csp(nonce, env) {
  return ["default-src 'self'", `script-src 'nonce-${nonce}' https://static.cloudflareinsights.com`, "style-src 'self' 'unsafe-inline'", "img-src 'self' data: blob:", "font-src 'self'", "connect-src 'self' https://cloudflareinsights.com",
    "object-src 'none'", "base-uri 'none'", "form-action 'self'", "frame-ancestors 'none'", "manifest-src 'self'", ...(secure(env) ? ['upgrade-insecure-requests'] : [])].join('; ');
}
async function asset(env, req, path) { const u = new URL(req.url); u.pathname = path; u.search = ''; return env.ASSETS.fetch(new Request(u.toString(), { method: 'GET' })); }
async function page(env, req, path, status, head) {
  const r = await asset(env, req, path);
  if (!r.ok) return new Response('Not found', { status: 404 });
  const nonce = b64(rnd(16));
  let html = await r.text();
  if (accountsOn(env)) html = html.replace('<html lang="en">', '<html lang="en" data-accounts="on">');
  html = html.replace(/<script>/g, `<script nonce="${nonce}">`).replaceAll('https://kalimech.example.com', env.BASE_URL.replace(/\/$/, ''));
  const h = withHeaders(env, new Headers(), { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache', 'Content-Security-Policy': csp(nonce, env) });
  return new Response(head ? null : html, { status, headers: h });
}
const ROUTES = new Set(['fasteners', 'motion', 'mounting', 'gearboxes', 'geartypes', 'screws', 'nuts', 'washers', 'spacers', 'tnuts', 'pulleys', 'gears', 'cycloidal', 'planetary', 'harmonic', 'shafts', 'couplers', 'bearings', 'brackets', 'motors', 'belts', 'torque']);
/* ACCOUNTS = "off" in wrangler.toml: no logins, no emails, no database. The page hides every account feature. */
const accountsOn = (env) => String(env.ACCOUNTS || 'on').toLowerCase() !== 'off';
const notFound = (env, req, head) => page(env, req, '/404.html', 404, head);

/* ---------- contact form ----------
   Emails a visitor's message to our own inbox with Cloudflare Email Sending (the EMAIL binding in wrangler.toml).
   Nothing is stored. Works with ACCOUNTS = "off". If EMAIL isn't set up, it answers 503 and the page opens the visitor's email app instead. */
const KINDS = { sponsor: 'Sponsorship', feedback: 'Feedback', review: 'Review', other: 'Message' };
const clean = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim().slice(0, n);
const oneLine = (v, n) => clean(v, n).replace(/[\r\n\u2028\u2029]+/g, ' ');
async function contact(req, env) {
  const base = new URL(env.BASE_URL), okOrigin = [base.origin, base.origin.replace('://', '://www.')];
  const sfs = req.headers.get('sec-fetch-site');
  if (!okOrigin.includes(req.headers.get('origin') || '') || req.headers.get('x-kalimech') !== '1' || (sfs && sfs !== 'same-origin')) return json(env, 403, { error: 'Request blocked.' });
  if (!env.EMAIL || !env.CONTACT_TO || !env.FORM_FROM) return json(env, 503, { error: 'Contact form is not set up.' });
  const ip = req.headers.get('cf-connecting-ip') || 'unknown';
  for (const [rl, key] of [[env.CONTACT_RL, 'ip:' + ip], [env.CONTACT_RL_ALL, 'all']]) {
    if (rl && !(await rl.limit({ key })).success) return json(env, 429, { error: 'Too many messages. Try again in a minute.' });
  }
  const b = await readJson(req);
  if (clean(b.website, 200) || !(Number(b.ms) >= 2500)) return json(env, 200, { ok: true });   // honeypot filled or sent too fast: a bot, drop it quietly
  const kind = Object.hasOwn(KINDS, b.kind) ? b.kind : 'other';
  const name = oneLine(b.name, 100), email = oneLine(b.email, 200), org = kind === 'sponsor' ? oneLine(b.org, 200) : '', message = clean(b.message, 4000);
  const rating = kind === 'review' ? Math.max(0, Math.min(5, Math.round(Number(b.rating) || 0))) : 0;
  if (!name || !/^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/.test(email) || message.length < 5 || (kind === 'review' && !rating)) return json(env, 400, { error: 'Please fill in your name, a valid email and a message.' });
  const lang = /^(en|tr|es|zh|it)$/.test(b.lang) ? b.lang : 'en';
  const lines = [`${KINDS[kind]} from the KaliMech website`, '', `Name: ${name}`, `Email: ${email}`];
  if (org) lines.push(`Company / website: ${org}`);
  if (rating) lines.push(`Rating: ${'★'.repeat(rating)}${'☆'.repeat(5 - rating)} (${rating}/5)`);
  lines.push(`Site language: ${lang}`, '', message, '', '--', 'Press Reply to answer them.');
  try {
    await env.EMAIL.send({ to: env.CONTACT_TO, from: { email: env.FORM_FROM, name: 'KaliMech website' }, replyTo: { email, name },
      subject: `[KaliMech] ${KINDS[kind]}: ${name}`.slice(0, 150), text: lines.join('\n') });
  } catch (e) {
    console.error('contact send failed', e && (e.code || e.message));
    return json(env, 502, { error: 'Could not send.' });
  }
  return json(env, 200, { ok: true });
}

/* ---------- entry ---------- */
export default {
  async fetch(req, env, ctx) {
    let url;
    try { url = new URL(req.url); } catch { return new Response('Bad request', { status: 400 }); }
    const p = url.pathname, m = req.method, c = new Ctx(req, env, ctx);
    try {
      if (p === '/healthz') {
        let ok = true; if (accountsOn(env)) { try { await env.DB.prepare('SELECT 1').first(); } catch { ok = false; } }
        return json(env, ok ? 200 : 503, { ok });
      }
      if (p === '/api/contact' && m === 'POST') return await contact(req, env);
      if (p.startsWith('/api/ai/')) return await aiRoute(req, env, ctx, p, { json, readJson, alert, cookies, cookieName, secure, withHeaders });
      if (p.startsWith('/api/')) {
        if (!accountsOn(env)) return json(env, 404, { error: 'Not found.' });
        if (await c.lim('all:' + c.ip, 300, 60e3)) return c.out(429, { error: 'Slow down a little.' });
        const h = api[`${m} ${p}`];
        if (!h) return c.out(404, { error: 'Not found.' });
        const sfs = req.headers.get('sec-fetch-site');
        if (req.headers.get('x-kalimech') !== '1' || (sfs && sfs !== 'same-origin' && sfs !== 'none')) return c.out(403, { error: 'Request blocked.' });
        let body = {};
        if (m === 'POST') { if (req.headers.get('origin') !== new URL(env.BASE_URL).origin) return c.out(403, { error: 'Request blocked.' }); body = await readJson(req); }
        return await h(c, body);
      }
      if ((m === 'GET' || m === 'HEAD') && (p === '/' || p === '/index.html')) return page(env, req, '/index.html', 200, m === 'HEAD');
      if ((m === 'GET' || m === 'HEAD') && STATIC.has(p)) {
        const r = await asset(env, req, p);
        if (!r.ok) return notFound(env, req, m === 'HEAD');
        const h = withHeaders(env, new Headers(r.headers), { 'Cache-Control': STATIC.get(p) });
        const body = /\.(txt|xml|webmanifest)$/.test(p) ? (await r.text()).replaceAll('https://kalimech.example.com', env.BASE_URL.replace(/\/$/, '')) : r.body;
        return new Response(m === 'HEAD' ? null : body, { status: 200, headers: h });
      }
      // one real page per category and tool (dist-static/<route>/index.html, made by dev/routes.py), so search engines can list them
      if ((m === 'GET' || m === 'HEAD') && /^\/[a-z]{3,12}\/?$/.test(p)) {
        const route = p.replace(/\/$/, '');
        if (ROUTES.has(route.slice(1))) return page(env, req, route + '/index.html', 200, m === 'HEAD');
      }
      // sponsor logos: only plain image files in /sponsors/ (no SVG: it could run scripts on this site)
      if ((m === 'GET' || m === 'HEAD') && /^\/sponsors\/[a-z0-9-]{1,40}\.(png|jpe?g|webp)$/.test(p)) {
        const r = await asset(env, req, p);
        if (!r.ok) return notFound(env, req, m === 'HEAD');
        return new Response(m === 'HEAD' ? null : r.body, { status: 200, headers: withHeaders(env, new Headers(r.headers), { 'Cache-Control': 'public, max-age=3600' }) });
      }
      if (m === 'GET' && p === '/.well-known/security.txt') {
        return new Response(`Contact: mailto:${env.SECURITY_EMAIL || 'security@example.com'}\nExpires: ${new Date(now() + 365 * 864e5).toISOString()}\nPreferred-Languages: en, tr, es, zh, it\nCanonical: ${env.BASE_URL.replace(/\/$/, '')}/.well-known/security.txt\n`, { headers: withHeaders(env, new Headers(), { 'Content-Type': 'text/plain; charset=utf-8' }) });
      }
      // everything else, including /admin, /.env, /wp-admin, /api-docs, /server.js, /data …: one plain 404 page
      return notFound(env, req, m === 'HEAD');
    } catch (e) {
      if (e && e.code >= 400 && e.code < 500) return json(env, e.code, { error: e.code === 413 ? 'Request too large.' : 'Bad request.' });
      ctx.waitUntil(alert(env, 'error', e && e.stack || e));
      return json(env, 500, { error: 'Something went wrong on our side. Try again.' });
    }
  },

  /* hourly clean-up (see [triggers] in wrangler.toml) */
  async scheduled(event, env, ctx) {
    if (!accountsOn(env)) return;
    const n = now();
    await env.DB.batch([
      env.DB.prepare('DELETE FROM sessions WHERE expires_at<=?').bind(n),
      env.DB.prepare('DELETE FROM tokens WHERE expires_at<=?').bind(n),
      env.DB.prepare('DELETE FROM pending WHERE expires_at<=?').bind(n),
      env.DB.prepare('DELETE FROM tickets WHERE exp<=?').bind(n),
      env.DB.prepare('DELETE FROM rl WHERE reset<=?').bind(n),
    ]);
  },
};
