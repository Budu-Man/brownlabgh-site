const crypto = require('crypto');
const KV_URL = () => process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const KV_TOKEN = () => process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
async function r(...cmd) {
  const x = await fetch(KV_URL(), { method: 'POST', headers: { Authorization: 'Bearer ' + KV_TOKEN() }, body: JSON.stringify(cmd) });
  const j = await x.json();
  if (j.error) throw new Error(j.error);
  return j.result;
}
const sign = (s) => crypto.createHmac('sha256', process.env.SESSION_SECRET).update(s).digest('base64url');
const rand = (n) => Array.from(crypto.randomBytes(n), (b) => 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'[b % 32]).join('');
const same = (a, b) => { const x = crypto.createHash('sha256').update(String(a)).digest(), y = crypto.createHash('sha256').update(String(b)).digest(); return crypto.timingSafeEqual(x, y); };
const ipOf = (req) => String(req.headers['x-forwarded-for'] || 'x').split(',')[0].trim();
function sessionCode(req) {
  const m = /(?:^|; )bl_sess=([^;]+)/.exec(req.headers.cookie || '');
  if (!m) return null;
  const [code, exp, sig] = decodeURIComponent(m[1]).split('.');
  if (!code || !exp || !sig || Number(exp) < Date.now() || !same(sig, sign(code + '.' + exp))) return null;
  return code;
}
const REQUIRED = ['student', 'dob', 'age', 'parent', 'relationship', 'phone', 'email', 'location', 'emergency_name', 'emergency_phone', 'package', 'days', 'photo', 'signature', 'signed_date'];
const OPTIONAL = ['gender', 'school', 'experience', 'health', 'time'];
const CONSENTS = ['consent_activities', 'consent_contact', 'consent_terms'];

module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') return res.status(405).json({ error: 'POST only' });
  if (!KV_URL() || !KV_TOKEN() || !process.env.SESSION_SECRET || !process.env.ADMIN_KEY) return res.status(500).json({ error: 'The server is not set up yet.' });
  const b = req.body && typeof req.body === 'object' ? req.body : {};
  try {
    if (b.a === 'newcode' || b.a === 'list') {
      const n = await r('INCR', 'rla:' + ipOf(req));
      if (n === 1) await r('EXPIRE', 'rla:' + ipOf(req), 600);
      if (n > 20 || !same(req.headers['x-admin-key'] || '', process.env.ADMIN_KEY)) return res.status(401).json({ error: 'Wrong admin password.' });
      if (b.a === 'newcode') {
        for (let i = 0; i < 5; i++) {
          const code = 'BL-' + rand(4) + '-' + rand(4);
          if (await r('SET', 'code:' + code, 'issued', 'NX', 'EX', 2592000)) return res.json({ ok: true, code });
        }
        return res.status(500).json({ error: 'Could not make a code. Try again.' });
      }
      const codes = (await r('LRANGE', 'regs', 0, 199)) || [];
      const items = [];
      for (const c of codes) { const v = await r('GET', 'reg:' + c); if (v) items.push({ code: c, ...JSON.parse(v) }); }
      return res.json({ ok: true, items });
    }
    if (b.a === 'verify') {
      const ip = ipOf(req);
      const n = await r('INCR', 'rl:' + ip);
      if (n === 1) await r('EXPIRE', 'rl:' + ip, 600);
      if (n > 10) return res.status(429).json({ error: 'Too many tries. Please wait 10 minutes and try again.' });
      const code = String(b.code || '').toUpperCase().replace(/[^A-Z0-9-]/g, '').slice(0, 20);
      if (!code || (await r('GET', 'code:' + code)) !== 'issued') return res.status(400).json({ error: 'That code is not valid. Check it, or message BrownLab.' });
      if (await r('GET', 'done:' + code)) return res.status(400).json({ error: 'This code has already been used.' });
      if (!(await r('SET', 'claim:' + code, '1', 'NX', 'EX', 86400))) return res.status(400).json({ error: 'This code has already been opened. Message BrownLab if you need a new one.' });
      const exp = Date.now() + 86400000;
      res.setHeader('Set-Cookie', 'bl_sess=' + encodeURIComponent(code + '.' + exp + '.' + sign(code + '.' + exp)) + '; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=86400');
      return res.json({ ok: true });
    }
    if (b.a === 'session') {
      const code = sessionCode(req);
      if (!code) return res.json({ ok: false });
      if (await r('GET', 'done:' + code)) return res.json({ ok: false, done: true, code });
      return res.json({ ok: !!(await r('GET', 'claim:' + code)) });
    }
    if (b.a === 'submit') {
      const code = sessionCode(req);
      if (!code || !(await r('GET', 'claim:' + code))) return res.status(401).json({ error: 'Please enter your registration code first.' });
      const d = b.data && typeof b.data === 'object' ? b.data : {};
      const data = {};
      for (const k of [...REQUIRED, ...OPTIONAL]) data[k] = String(d[k] == null ? '' : d[k]).trim().slice(0, 600);
      if (REQUIRED.some((k) => !data[k]) || CONSENTS.some((k) => d[k] !== true)) return res.status(400).json({ error: 'Please fill in every required box and tick all the agreements.' });
      if (!(await r('SET', 'done:' + code, '1', 'NX'))) return res.status(409).json({ error: 'This registration has already been sent.' });
      await r('SET', 'reg:' + code, JSON.stringify({ at: new Date().toISOString(), data }));
      await r('RPUSH', 'regs', code);
      return res.json({ ok: true, code });
    }
    return res.status(400).json({ error: 'Unknown request.' });
  } catch (e) {
    return res.status(500).json({ error: 'Server problem. Please try again.' });
  }
};
