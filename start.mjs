import { createConfiguredApp } from './lib/runtime.mjs';

const config = process.env;
const server = await createConfiguredApp(config);
const port = Number(config.PORT || 3000);
if (!Number.isInteger(port) || port < 0 || port > 65535) {
  throw new Error('PORT must be an integer between 0 and 65535.');
}
const host = config.HOST || (config.NODE_ENV === 'production' ? '0.0.0.0' : '127.0.0.1');
server.listen(port, host, () => console.log('Open ' + config.APP_ORIGIN));
