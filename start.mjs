import { mkdirSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { createApp } from './server.mjs';
const config = process.env;
const dbPath = resolve(config.DATABASE_PATH || 'data/auth.sqlite');
mkdirSync(dirname(dbPath), { recursive: true, mode: 0o700 });
const server = createApp({ config, dbPath });
server.listen(Number(config.PORT || 3000), config.HOST || '127.0.0.1', () => console.log('Open ' + config.APP_ORIGIN));
