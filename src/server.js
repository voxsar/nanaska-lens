import express from 'express';
import QRCode from 'qrcode';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { openDatabase, seedAdmin, seedFirstLink } from './db.js';
import { anonymizeIp, hashPassword, parseCookies, parseUserAgent, randomToken, safeReturnPath, sha256, verifyPassword } from './security.js';

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const config = {
  port: Number(process.env.PORT || 4317),
  baseUrl: (process.env.BASE_URL || 'http://localhost:4317').replace(/\/$/, ''),
  dbPath: process.env.DB_PATH || resolve(ROOT, 'data/lens.sqlite'),
  sessionSecret: process.env.SESSION_SECRET || randomToken(),
  analyticsSalt: process.env.ANALYTICS_SALT || randomToken(),
  secureCookies: (process.env.BASE_URL || '').startsWith('https://'),
  brevoKey: process.env.BREVO_KEY || '',
  mailFrom: process.env.MAIL_FROM || 'no-reply@nanaska.com',
  mailFromName: process.env.MAIL_FROM_NAME || 'Nanaska Lens',
};
const initialDestination = 'https://docs.google.com/forms/d/e/1FAIpQLSeIZ9HYDiyvU2UcsUfvaVZRLOTz8sfM6yz8NqsgTx8H5RiRYQ/viewform';
const db = openDatabase(config.dbPath);
seedAdmin(db, process.env.ADMIN_EMAIL, process.env.ADMIN_PASSWORD);
seedFirstLink(db, initialDestination);

const app = express();
app.set('view engine', 'ejs');
app.set('views', resolve(ROOT, 'views'));
app.set('trust proxy', Number(process.env.TRUST_PROXY || 1));
app.use(express.urlencoded({ extended: false, limit: '64kb' }));
app.use(express.json({ limit: '64kb' }));
app.use('/assets', express.static(resolve(ROOT, 'public'), { maxAge: '7d', etag: true }));
app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'"
  });
  next();
});

const loginAttempts = new Map();
setInterval(() => {
  const now = Date.now();
  for (const [key, value] of loginAttempts) if (value.reset < now) loginAttempts.delete(key);
  db.prepare("DELETE FROM sessions WHERE expires_at < datetime('now')").run();
}, 15 * 60 * 1000).unref();

app.use((req, res, next) => {
  const token = parseCookies(req.headers.cookie).lens_session;
  if (token) {
    req.session = db.prepare(`SELECT s.csrf_token, s.expires_at, u.id, u.email, u.name, u.role
      FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ? AND s.expires_at > datetime('now')`).get(sha256(`${token}:${config.sessionSecret}`));
  }
  res.locals.user = req.session || null;
  res.locals.csrf = req.session?.csrf_token || '';
  res.locals.baseUrl = config.baseUrl;
  res.locals.path = req.path;
  res.locals.message = typeof req.query.message === 'string' ? req.query.message : '';
  next();
});

function requireAuth(req, res, next) {
  if (!req.session) return res.redirect(`/login?next=${encodeURIComponent(req.originalUrl)}`);
  next();
}
function requireAdmin(req, res, next) {
  if (!req.session) return res.redirect('/login');
  if (req.session.role !== 'admin') return res.status(403).render('error', { status: 403, title: 'Access denied', detail: 'Administrator access is required.' });
  next();
}
function csrf(req, res, next) {
  if (!req.session || req.body._csrf !== req.session.csrf_token) return res.status(403).render('error', { status: 403, title: 'Request expired', detail: 'Refresh the page and try again.' });
  next();
}
function validSlug(slug) { return /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/.test(slug); }
function validHttpUrl(value) {
  try { const url = new URL(value); return ['http:', 'https:'].includes(url.protocol); } catch { return false; }
}
function validNanaskaEmail(value) {
  return /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@nanaska\.com$/i.test(value);
}
async function sendVerificationEmail(email, name, token) {
  if (!config.brevoKey) throw new Error('Brevo is not configured');
  const verificationUrl = `${config.baseUrl}/verify-email?token=${encodeURIComponent(token)}`;
  const safeName = name.replace(/[<>&"']/g, '');
  const response = await fetch('https://api.brevo.com/v3/smtp/email', {
    method: 'POST',
    headers: { 'api-key': config.brevoKey, 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({
      sender: { email: config.mailFrom, name: config.mailFromName }, to: [{ email, name }],
      subject: 'Verify your Nanaska Lens account',
      htmlContent: `<div style="font-family:Arial,sans-serif;max-width:560px;margin:auto;color:#101827"><h1 style="color:#132a3f">Nanaska <span style="color:#18b6c9">Lens</span></h1><p>Hi ${safeName},</p><p>Verify your Nanaska email address to activate your short-link account.</p><p style="margin:32px 0"><a href="${verificationUrl}" style="background:#18b6c9;color:#062c32;padding:13px 20px;border-radius:7px;text-decoration:none;font-weight:bold">Verify email address</a></p><p style="color:#667085;font-size:13px">This link expires in one hour. If you did not request it, you can ignore this email.</p></div>`,
      textContent: `Verify your Nanaska Lens account: ${verificationUrl}\n\nThis link expires in one hour.`
    })
  });
  if (!response.ok) throw new Error(`Brevo rejected email (${response.status})`);
}
function ownerClause(user, alias = 'l') { return user.role === 'admin' ? { sql: '1=1', args: [] } : { sql: `${alias}.owner_id = ?`, args: [user.id] }; }
function linkForm(body) {
  return {
    slug: String(body.slug || '').trim(), title: String(body.title || '').trim(),
    destination_url: String(body.destination_url || '').trim(), description: String(body.description || '').trim().slice(0, 500),
    redirect_code: [301, 302, 307, 308].includes(Number(body.redirect_code)) ? Number(body.redirect_code) : 302,
    active: body.active === '1' ? 1 : 0, expires_at: body.expires_at ? String(body.expires_at).replace('T', ' ') : null
  };
}
function formError(link) {
  if (!validSlug(link.slug)) return 'Alias must start with a letter or number and use only letters, numbers, hyphens, or underscores.';
  if (!link.title) return 'A title is required.';
  if (!validHttpUrl(link.destination_url)) return 'Enter a valid http:// or https:// destination.';
  return '';
}

app.get('/', (req, res) => res.redirect(req.session ? '/dashboard' : '/login'));
app.get('/health', (req, res) => res.json({ status: 'ok', service: 'nanaska-lens' }));
app.get('/login', (req, res) => {
  if (req.session) return res.redirect('/dashboard');
  res.render('login', { error: '', next: safeReturnPath(req.query.next) });
});
app.get('/register', (req, res) => {
  if (req.session) return res.redirect('/dashboard');
  res.render('register', { error: '', sent: false });
});
app.post('/register', async (req, res) => {
  const key = `register:${anonymizeIp(req.ip, config.analyticsSalt)}`;
  const attempt = loginAttempts.get(key) || { count: 0, reset: Date.now() + 60 * 60 * 1000 };
  if (attempt.count >= 5 && attempt.reset > Date.now()) return res.status(429).render('register', { error: 'Too many requests. Try again later.', sent: false });
  const email = String(req.body.email || '').trim().toLowerCase();
  const name = String(req.body.name || '').trim().slice(0, 120);
  const password = String(req.body.password || '');
  if (req.body.website) return res.render('register', { error: '', sent: true });
  if (!validNanaskaEmail(email)) return res.status(422).render('register', { error: 'Use your @nanaska.com email address.', sent: false });
  if (!name || password.length < 12) return res.status(422).render('register', { error: 'Enter your name and a password of at least 12 characters.', sent: false });
  if (db.prepare('SELECT id FROM users WHERE email=?').get(email)) return res.status(422).render('register', { error: 'An account already exists for this email. Sign in instead.', sent: false });
  const token = randomToken();
  db.prepare("DELETE FROM email_verifications WHERE email=? OR expires_at < datetime('now')").run(email);
  db.prepare("INSERT INTO email_verifications(token_hash,email,name,password_hash,expires_at) VALUES(?,?,?,?,datetime('now','+1 hour'))")
    .run(sha256(`${token}:${config.sessionSecret}`), email, name, hashPassword(password));
  try {
    await sendVerificationEmail(email, name, token);
    attempt.count += 1; loginAttempts.set(key, attempt);
    res.render('register', { error: '', sent: true });
  } catch (error) {
    console.error('Verification email failed:', error.message);
    db.prepare('DELETE FROM email_verifications WHERE token_hash=?').run(sha256(`${token}:${config.sessionSecret}`));
    res.status(502).render('register', { error: 'The verification email could not be sent. Please try again shortly.', sent: false });
  }
});
app.get('/verify-email', (req, res) => {
  const token = String(req.query.token || '');
  const pending = token ? db.prepare("SELECT * FROM email_verifications WHERE token_hash=? AND expires_at > datetime('now')").get(sha256(`${token}:${config.sessionSecret}`)) : null;
  if (!pending) return res.status(400).render('verified', { success: false });
  try {
    const result = db.prepare("INSERT INTO users(email,name,password_hash,role,email_verified_at) VALUES(?,?,?,'member',datetime('now'))")
      .run(pending.email, pending.name, pending.password_hash);
    db.prepare('DELETE FROM email_verifications WHERE email=?').run(pending.email);
    const sessionToken = randomToken(); const csrfToken = randomToken(24);
    db.prepare("INSERT INTO sessions(token_hash,user_id,csrf_token,expires_at) VALUES(?,?,?,datetime('now','+14 days'))")
      .run(sha256(`${sessionToken}:${config.sessionSecret}`), result.lastInsertRowid, csrfToken);
    res.cookie('lens_session', sessionToken, { httpOnly: true, secure: config.secureCookies, sameSite: 'lax', maxAge: 14 * 86400000, path: '/' });
    res.render('verified', { success: true });
  } catch {
    db.prepare('DELETE FROM email_verifications WHERE email=?').run(pending.email);
    res.status(409).render('verified', { success: false });
  }
});
app.post('/login', (req, res) => {
  const key = anonymizeIp(req.ip, config.analyticsSalt);
  const attempt = loginAttempts.get(key) || { count: 0, reset: Date.now() + 15 * 60 * 1000 };
  if (attempt.count >= 8 && attempt.reset > Date.now()) return res.status(429).render('login', { error: 'Too many attempts. Try again in 15 minutes.', next: '/dashboard' });
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(String(req.body.email || '').trim());
  if (!user || !user.email_verified_at || !verifyPassword(String(req.body.password || ''), user.password_hash)) {
    attempt.count += 1; loginAttempts.set(key, attempt);
    return res.status(401).render('login', { error: 'Email or password is incorrect.', next: safeReturnPath(req.body.next) });
  }
  loginAttempts.delete(key);
  const token = randomToken(); const csrfToken = randomToken(24);
  db.prepare("INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at) VALUES (?, ?, ?, datetime('now', '+14 days'))")
    .run(sha256(`${token}:${config.sessionSecret}`), user.id, csrfToken);
  db.prepare("UPDATE users SET last_login_at = datetime('now') WHERE id = ?").run(user.id);
  res.cookie('lens_session', token, { httpOnly: true, secure: config.secureCookies, sameSite: 'lax', maxAge: 14 * 86400000, path: '/' });
  res.redirect(safeReturnPath(req.body.next));
});
app.post('/logout', requireAuth, csrf, (req, res) => {
  const token = parseCookies(req.headers.cookie).lens_session;
  if (token) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha256(`${token}:${config.sessionSecret}`));
  res.clearCookie('lens_session', { path: '/' }); res.redirect('/login');
});
app.get('/account', requireAuth, (req, res) => res.render('account', { error: '' }));
app.post('/account/password', requireAuth, csrf, (req, res) => {
  const currentPassword = String(req.body.current_password || '');
  const newPassword = String(req.body.new_password || '');
  const user = db.prepare('SELECT password_hash FROM users WHERE id=?').get(req.session.id);
  if (!verifyPassword(currentPassword, user.password_hash)) return res.status(422).render('account', { error: 'Your current password is incorrect.' });
  if (newPassword.length < 12) return res.status(422).render('account', { error: 'The new password must contain at least 12 characters.' });
  db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hashPassword(newPassword), req.session.id);
  const token = parseCookies(req.headers.cookie).lens_session;
  db.prepare('DELETE FROM sessions WHERE user_id=? AND token_hash<>?').run(req.session.id, sha256(`${token}:${config.sessionSecret}`));
  res.redirect('/account?message=' + encodeURIComponent('Password updated. Other sessions were signed out.'));
});

app.get('/dashboard', requireAuth, (req, res) => {
  const own = ownerClause(req.session);
  const stats = db.prepare(`SELECT count(*) links, sum(active) active,
    coalesce(sum((SELECT count(*) FROM clicks c WHERE c.link_id=l.id AND c.is_bot=0)),0) clicks,
    coalesce(sum((SELECT count(DISTINCT c.ip_hash) FROM clicks c WHERE c.link_id=l.id AND c.is_bot=0)),0) visitors
    FROM links l WHERE ${own.sql}`).get(...own.args);
  const links = db.prepare(`SELECT l.*, u.name owner_name,
    (SELECT count(*) FROM clicks c WHERE c.link_id=l.id AND c.is_bot=0) clicks,
    (SELECT count(*) FROM clicks c WHERE c.link_id=l.id AND c.is_bot=0 AND c.created_at >= datetime('now','-7 days')) recent_clicks,
    (SELECT max(created_at) FROM clicks c WHERE c.link_id=l.id) last_click
    FROM links l JOIN users u ON u.id=l.owner_id WHERE ${own.sql} ORDER BY l.updated_at DESC`).all(...own.args);
  const trend = db.prepare(`WITH RECURSIVE dates(day) AS (SELECT date('now','-13 days') UNION ALL SELECT date(day,'+1 day') FROM dates WHERE day < date('now'))
    SELECT dates.day, count(l.id) clicks FROM dates LEFT JOIN clicks c ON date(c.created_at)=dates.day AND c.is_bot=0
    LEFT JOIN links l ON l.id=c.link_id AND ${own.sql} GROUP BY dates.day ORDER BY dates.day`).all(...own.args);
  res.render('dashboard', { stats, links, trend });
});

app.get('/links/new', requireAuth, (req, res) => res.render('link-form', { editing: false, link: { slug: '', title: '', destination_url: '', description: '', redirect_code: 302, active: 1, expires_at: '' }, error: '' }));
app.post('/links', requireAuth, csrf, (req, res) => {
  const link = linkForm(req.body); const error = formError(link);
  if (error) return res.status(422).render('link-form', { editing: false, link, error });
  try {
    const result = db.prepare(`INSERT INTO links (owner_id, slug, title, destination_url, description, redirect_code, active, expires_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).run(req.session.id, link.slug, link.title, link.destination_url, link.description, link.redirect_code, link.active, link.expires_at);
    res.redirect(`/links/${result.lastInsertRowid}?message=${encodeURIComponent('Short link created')}`);
  } catch (err) {
    const message = String(err).includes('UNIQUE') ? 'That alias is already in use.' : 'The link could not be saved.';
    res.status(422).render('link-form', { editing: false, link, error: message });
  }
});

function findOwnedLink(req) {
  const own = ownerClause(req.session);
  return db.prepare(`SELECT l.*, u.name owner_name FROM links l JOIN users u ON u.id=l.owner_id WHERE l.id=? AND ${own.sql}`).get(Number(req.params.id), ...own.args);
}
app.get('/links/:id', requireAuth, (req, res) => {
  const link = findOwnedLink(req);
  if (!link) return res.status(404).render('error', { status: 404, title: 'Link not found', detail: 'This link does not exist or is not available to your account.' });
  const days = Math.min(365, Math.max(7, Number(req.query.days) || 30));
  const summary = db.prepare(`SELECT count(*) clicks, count(DISTINCT ip_hash) visitors,
    sum(CASE WHEN created_at >= datetime('now','-24 hours') THEN 1 ELSE 0 END) today,
    max(created_at) last_click FROM clicks WHERE link_id=? AND is_bot=0 AND created_at >= datetime('now', ?)`).get(link.id, `-${days} days`);
  const recent = db.prepare('SELECT * FROM clicks WHERE link_id=? ORDER BY created_at DESC LIMIT 100').all(link.id);
  const topReferrers = db.prepare(`SELECT referrer_host label, count(*) value FROM clicks WHERE link_id=? AND is_bot=0 AND created_at >= datetime('now', ?) GROUP BY referrer_host ORDER BY value DESC LIMIT 8`).all(link.id, `-${days} days`);
  const countries = db.prepare(`SELECT CASE WHEN country='' THEN 'Unknown' ELSE country END label, count(*) value FROM clicks WHERE link_id=? AND is_bot=0 AND created_at >= datetime('now', ?) GROUP BY country ORDER BY value DESC LIMIT 8`).all(link.id, `-${days} days`);
  const devices = db.prepare(`SELECT device label, count(*) value FROM clicks WHERE link_id=? AND is_bot=0 AND created_at >= datetime('now', ?) GROUP BY device ORDER BY value DESC`).all(link.id, `-${days} days`);
  const timeline = db.prepare(`SELECT date(created_at) day, count(*) clicks FROM clicks WHERE link_id=? AND is_bot=0 AND created_at >= datetime('now', ?) GROUP BY date(created_at) ORDER BY day`).all(link.id, `-${days} days`);
  res.render('link-detail', { link, summary, recent, topReferrers, countries, devices, timeline, days });
});
app.get('/links/:id/edit', requireAuth, (req, res) => {
  const link = findOwnedLink(req);
  if (!link) return res.status(404).render('error', { status: 404, title: 'Link not found', detail: '' });
  res.render('link-form', { editing: true, link, error: '' });
});
app.post('/links/:id', requireAuth, csrf, (req, res) => {
  const existing = findOwnedLink(req);
  if (!existing) return res.status(404).render('error', { status: 404, title: 'Link not found', detail: '' });
  const link = { ...linkForm(req.body), id: existing.id }; const error = formError(link);
  if (error) return res.status(422).render('link-form', { editing: true, link, error });
  try {
    db.prepare(`UPDATE links SET slug=?, title=?, destination_url=?, description=?, redirect_code=?, active=?, expires_at=?, updated_at=datetime('now') WHERE id=?`)
      .run(link.slug, link.title, link.destination_url, link.description, link.redirect_code, link.active, link.expires_at, link.id);
    res.redirect(`/links/${link.id}?message=${encodeURIComponent('Link updated. Existing QR codes still work.')}`);
  } catch (err) {
    res.status(422).render('link-form', { editing: true, link, error: String(err).includes('UNIQUE') ? 'That alias is already in use.' : 'The link could not be updated.' });
  }
});
app.post('/links/:id/toggle', requireAuth, csrf, (req, res) => {
  const link = findOwnedLink(req);
  if (!link) return res.status(404).render('error', { status: 404, title: 'Link not found', detail: '' });
  db.prepare("UPDATE links SET active=CASE active WHEN 1 THEN 0 ELSE 1 END, updated_at=datetime('now') WHERE id=?").run(link.id);
  res.redirect(`/links/${link.id}?message=${encodeURIComponent(link.active ? 'Link paused' : 'Link activated')}`);
});
app.post('/links/:id/delete', requireAuth, csrf, (req, res) => {
  const link = findOwnedLink(req);
  if (!link) return res.status(404).render('error', { status: 404, title: 'Link not found', detail: '' });
  db.prepare('DELETE FROM links WHERE id=?').run(link.id);
  res.redirect('/dashboard?message=' + encodeURIComponent('Link and its analytics deleted'));
});
app.get('/links/:id/qr.:format', requireAuth, async (req, res, next) => {
  try {
    const link = findOwnedLink(req); if (!link) return res.sendStatus(404);
    const url = `${config.baseUrl}/${encodeURIComponent(link.slug)}`;
    if (req.params.format === 'svg') { res.type('svg').send(await QRCode.toString(url, { type: 'svg', margin: 2, color: { dark: '#111827', light: '#ffffff' } })); }
    else if (req.params.format === 'png') { res.type('png').set('Content-Disposition', `attachment; filename="${link.slug}-qr.png"`).send(await QRCode.toBuffer(url, { width: 1000, margin: 3, errorCorrectionLevel: 'H' })); }
    else res.sendStatus(404);
  } catch (error) { next(error); }
});
app.get('/links/:id/export.csv', requireAuth, (req, res) => {
  const link = findOwnedLink(req); if (!link) return res.sendStatus(404);
  const rows = db.prepare('SELECT created_at,country,region,city,referrer_host,browser,os,device,is_bot,query_json FROM clicks WHERE link_id=? ORDER BY created_at DESC').all(link.id);
  const escape = value => `"${String(value ?? '').replaceAll('"', '""')}"`;
  const csv = ['Time,Country,Region,City,Referrer,Browser,OS,Device,Bot,Query', ...rows.map(row => Object.values(row).map(escape).join(','))].join('\n');
  res.type('text/csv').set('Content-Disposition', `attachment; filename="${link.slug}-analytics.csv"`).send(csv);
});

function findOwnedQr(req) {
  const own = ownerClause(req.session, 'q');
  return db.prepare(`SELECT q.id,q.owner_id,q.name,q.source_url,q.width,q.created_at,u.name owner_name
    FROM qr_codes q JOIN users u ON u.id=q.owner_id WHERE q.id=? AND ${own.sql}`).get(Number(req.params.id), ...own.args);
}
app.get('/qr-codes', requireAuth, (req, res) => {
  const own = ownerClause(req.session, 'q');
  const qrCodes = db.prepare(`SELECT q.id,q.name,q.source_url,q.width,q.created_at,u.name owner_name
    FROM qr_codes q JOIN users u ON u.id=q.owner_id WHERE ${own.sql} ORDER BY q.created_at DESC`).all(...own.args);
  res.render('qr-library', { qrCodes });
});
app.get('/qr-codes/new', requireAuth, (req, res) => res.render('qr-new', { error: '', qr: { name: '', source_url: '' } }));
app.post('/qr-codes', requireAuth, csrf, async (req, res, next) => {
  const qr = { name: String(req.body.name || '').trim().slice(0, 160), source_url: String(req.body.source_url || '').trim().slice(0, 4096) };
  if (!qr.name || !validHttpUrl(qr.source_url)) return res.status(422).render('qr-new', { error: 'Enter a name and a valid http:// or https:// link.', qr });
  try {
    const png = await QRCode.toBuffer(qr.source_url, { type: 'png', width: 1000, margin: 3, errorCorrectionLevel: 'H', color: { dark: '#111827', light: '#ffffff' } });
    const result = db.prepare('INSERT INTO qr_codes(owner_id,name,source_url,png_data,width) VALUES(?,?,?,?,1000)')
      .run(req.session.id, qr.name, qr.source_url, png);
    res.redirect(`/qr-codes?message=${encodeURIComponent(`QR code “${qr.name}” saved`) }#qr-${result.lastInsertRowid}`);
  } catch (error) { next(error); }
});
app.get('/qr-codes/:id/image.png', requireAuth, (req, res) => {
  const qr = findOwnedQr(req); if (!qr) return res.sendStatus(404);
  const stored = db.prepare('SELECT png_data FROM qr_codes WHERE id=?').get(qr.id);
  res.type('png').set('Cache-Control', 'private, max-age=3600').send(Buffer.from(stored.png_data));
});
app.get('/qr-codes/:id/download.png', requireAuth, (req, res) => {
  const qr = findOwnedQr(req); if (!qr) return res.sendStatus(404);
  const stored = db.prepare('SELECT png_data FROM qr_codes WHERE id=?').get(qr.id);
  const filename = qr.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 80) || 'qr-code';
  res.type('png').set('Content-Disposition', `attachment; filename="${filename}.png"`).send(Buffer.from(stored.png_data));
});
app.post('/qr-codes/:id/delete', requireAuth, csrf, (req, res) => {
  const qr = findOwnedQr(req); if (!qr) return res.sendStatus(404);
  db.prepare('DELETE FROM qr_codes WHERE id=?').run(qr.id);
  res.redirect('/qr-codes?message=' + encodeURIComponent('Saved QR code deleted'));
});

app.get('/users', requireAdmin, (req, res) => {
  const users = db.prepare(`SELECT u.id,u.email,u.name,u.role,u.created_at,u.last_login_at,count(DISTINCT l.id) links
    FROM users u LEFT JOIN links l ON l.owner_id=u.id GROUP BY u.id ORDER BY u.created_at`).all();
  res.render('users', { users, error: '' });
});
app.post('/users', requireAdmin, csrf, (req, res) => {
  const email = String(req.body.email || '').trim(); const name = String(req.body.name || '').trim(); const password = String(req.body.password || '');
  if (!email.includes('@') || !name || password.length < 12) {
    const users = db.prepare('SELECT u.*, (SELECT count(*) FROM links l WHERE l.owner_id=u.id) links FROM users u').all();
    return res.status(422).render('users', { users, error: 'Enter a name, valid email, and password of at least 12 characters.' });
  }
  try { db.prepare("INSERT INTO users(email,name,password_hash,role,email_verified_at) VALUES(?,?,?,?,datetime('now'))").run(email, name, hashPassword(password), req.body.role === 'admin' ? 'admin' : 'member'); res.redirect('/users?message=' + encodeURIComponent('Account created')); }
  catch { res.redirect('/users?message=' + encodeURIComponent('That email is already registered')); }
});

app.get('/:slug', (req, res, next) => {
  if (!validSlug(req.params.slug)) return next();
  const link = db.prepare('SELECT * FROM links WHERE slug=?').get(req.params.slug);
  if (!link) return next();
  if (!link.active || (link.expires_at && new Date(link.expires_at + 'Z') < new Date())) return res.status(410).render('error', { status: 410, title: 'Link unavailable', detail: 'This short link is paused or has expired.' });
  const ua = String(req.headers['user-agent'] || '').slice(0, 500); const parsed = parseUserAgent(ua);
  const referrer = String(req.get('referer') || '').slice(0, 1000);
  let referrerHost = 'Direct'; try { if (referrer) referrerHost = new URL(referrer).hostname; } catch {}
  const query = Object.fromEntries(Object.entries(req.query).slice(0, 30).map(([key, value]) => [key.slice(0, 100), String(value).slice(0, 500)]));
  db.prepare(`INSERT INTO clicks(link_id,ip_hash,country,region,city,referrer,referrer_host,user_agent,browser,os,device,is_bot,query_json)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(link.id, anonymizeIp(req.ip, config.analyticsSalt),
      String(req.get('cf-ipcountry') || '').slice(0, 8), String(req.get('x-vercel-ip-country-region') || '').slice(0, 100),
      String(req.get('x-vercel-ip-city') || '').slice(0, 100), referrer, referrerHost, ua, parsed.browser, parsed.os, parsed.device, parsed.bot, JSON.stringify(query));
  res.set('Cache-Control', 'no-store').redirect(link.redirect_code, link.destination_url);
});

app.use((req, res) => res.status(404).render('error', { status: 404, title: 'Not found', detail: 'The page or short link does not exist.' }));
app.use((error, req, res, next) => { console.error(error); if (res.headersSent) return next(error); res.status(500).render('error', { status: 500, title: 'Something went wrong', detail: 'Please try again.' }); });

if (process.env.NODE_ENV !== 'test') app.listen(config.port, '127.0.0.1', () => console.log(`Nanaska Lens listening on 127.0.0.1:${config.port}`));
export { app, db, config };
