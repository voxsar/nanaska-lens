import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { hashPassword } from './security.js';

export function openDatabase(path) {
  mkdirSync(dirname(path), { recursive: true });
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      name TEXT NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'member',
      created_at TEXT NOT NULL DEFAULT (datetime('now')), last_login_at TEXT,
      email_verified_at TEXT
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      csrf_token TEXT NOT NULL, expires_at TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS links (
      id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), slug TEXT NOT NULL UNIQUE COLLATE NOCASE,
      title TEXT NOT NULL, destination_url TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
      redirect_code INTEGER NOT NULL DEFAULT 302 CHECK (redirect_code IN (301, 302, 307, 308)),
      active INTEGER NOT NULL DEFAULT 1, expires_at TEXT, created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS clicks (
      id INTEGER PRIMARY KEY, link_id INTEGER NOT NULL REFERENCES links(id) ON DELETE CASCADE,
      created_at TEXT NOT NULL DEFAULT (datetime('now')), ip_hash TEXT NOT NULL,
      country TEXT NOT NULL DEFAULT '', region TEXT NOT NULL DEFAULT '', city TEXT NOT NULL DEFAULT '',
      referrer TEXT NOT NULL DEFAULT '', referrer_host TEXT NOT NULL DEFAULT 'Direct',
      user_agent TEXT NOT NULL DEFAULT '', browser TEXT NOT NULL DEFAULT 'Other', os TEXT NOT NULL DEFAULT 'Other',
      device TEXT NOT NULL DEFAULT 'Other', is_bot INTEGER NOT NULL DEFAULT 0, query_json TEXT NOT NULL DEFAULT '{}'
    );
    CREATE INDEX IF NOT EXISTS idx_clicks_link_created ON clicks(link_id, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_clicks_created ON clicks(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);
    CREATE TABLE IF NOT EXISTS qr_codes (
      id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      name TEXT NOT NULL, source_url TEXT NOT NULL, png_data BLOB NOT NULL,
      width INTEGER NOT NULL DEFAULT 1000, created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_qr_codes_owner_created ON qr_codes(owner_id, created_at DESC);
    CREATE TABLE IF NOT EXISTS email_verifications (
      token_hash TEXT PRIMARY KEY, email TEXT NOT NULL COLLATE NOCASE, name TEXT NOT NULL,
      password_hash TEXT NOT NULL, expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_verification_email ON email_verifications(email);
  `);
  const userColumns = db.prepare('PRAGMA table_info(users)').all().map(column => column.name);
  if (!userColumns.includes('email_verified_at')) db.exec('ALTER TABLE users ADD COLUMN email_verified_at TEXT');
  return db;
}

export function seedAdmin(db, email, password) {
  if (!email || !password) return;
  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (!existing) db.prepare('INSERT INTO users (email, name, password_hash, role) VALUES (?, ?, ?, ?)')
    .run(email, 'Administrator', hashPassword(password), 'admin');
  db.prepare("UPDATE users SET email_verified_at=coalesce(email_verified_at,datetime('now')) WHERE email=? AND role='admin'").run(email);
}

export function seedFirstLink(db, destination) {
  const owner = db.prepare("SELECT id FROM users ORDER BY CASE role WHEN 'admin' THEN 0 ELSE 1 END, id LIMIT 1").get();
  if (!owner) return;
  db.prepare(`INSERT INTO links (owner_id, slug, title, destination_url, description)
    VALUES (?, '1', 'Nanaska registration form', ?, 'Initial registration form')
    ON CONFLICT(slug) DO NOTHING`).run(owner.id, destination);
}
