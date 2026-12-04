import { mkdirSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { createApp } from './server.mjs';
import { openPostgresStore, openStore } from './lib/store.mjs';
const config = process.env;
const dbPath = resolve(config.DATABASE_PATH || 'data/auth.sqlite');
let store;
if (config.NODE_ENV === 'production' && !config.DATABASE_URL?.trim()) {
  throw new Error('DATABASE_URL is required in production. Configure PostgreSQL before starting the server.');
}
if (config.DATABASE_URL?.trim()) store = await openPostgresStore(config);
else {
  mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
  store = openStore(dbPath);
}
const server = createApp({ config, dbPath, store });
server.listen(Number(config.PORT || 3000), config.HOST || '127.0.0.1', () => console.log('Open ' + config.APP_ORIGIN));
