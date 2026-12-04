import { mkdirSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { createApp } from '../server.mjs';
import { openPostgresStore, openStore } from './store.mjs';

export async function createConfiguredApp(config = process.env) {
  const dbPath = config.DATABASE_PATH === ':memory:'
    ? ':memory:'
    : resolve(config.DATABASE_PATH || 'data/auth.sqlite');

  if (config.NODE_ENV === 'production' && !config.DATABASE_URL?.trim()) {
    throw new Error('DATABASE_URL is required in production. Configure PostgreSQL before starting the server.');
  }

  let store;
  if (config.DATABASE_URL?.trim()) {
    store = await openPostgresStore(config);
  } else {
    if (dbPath !== ':memory:') mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
    store = openStore(dbPath);
  }

  return createApp({ config, dbPath, store });
}
