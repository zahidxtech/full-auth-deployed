import { DatabaseSync } from 'node:sqlite';
import { Problem } from './security.mjs';

export function openStore(path) {
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY, first TEXT NOT NULL, last TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL, phone TEXT UNIQUE, password TEXT, google TEXT UNIQUE
    );
    CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, uid INTEGER REFERENCES users(id), expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS flows (
      id TEXT PRIMARY KEY, kind TEXT NOT NULL, uid INTEGER REFERENCES users(id), method TEXT,
      dest TEXT, payload TEXT NOT NULL, hash TEXT, tries INTEGER NOT NULL DEFAULT 0, expires INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS flow_dest ON flows(dest);
    CREATE TABLE IF NOT EXISTS limits (key TEXT PRIMARY KEY, hits INTEGER NOT NULL, expires INTEGER NOT NULL);
  `);
  const run = (sql, ...args) => db.prepare(sql).run(...args);
  const one = (sql, ...args) => db.prepare(sql).get(...args);
  function transact(fn) {
    db.exec('BEGIN IMMEDIATE');
    try { const out = fn(); db.exec('COMMIT'); return out; }
    catch (e) { db.exec('ROLLBACK'); throw e; }
  }
  function limit(key, max, ms) {
    const now = Date.now();
    const { hits, expires } = one(`INSERT INTO limits VALUES (?, 1, ?) ON CONFLICT(key) DO UPDATE SET
      hits = CASE WHEN expires <= ? THEN 1 ELSE hits+1 END,
      expires = CASE WHEN expires <= ? THEN excluded.expires ELSE expires END RETURNING hits, expires`,
      key, now + ms, now, now);
    if (hits > max) {
      const error = new Problem(429, 'This action is temporarily paused.');
      error.retryAfter = Math.max(1, Math.ceil((expires - now) / 1000));
      throw error;
    }
  }
  function cleanup() {
    for (const table of ['flows', 'sessions', 'limits']) run('DELETE FROM ' + table + ' WHERE expires <= ?', Date.now());
  }
  return { db, one, run, transact, limit, cleanup };
}
