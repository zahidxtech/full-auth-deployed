import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { randomBytes } from 'node:crypto';

test('Vercel function serves the app without starting its own listener', async t => {
  const env = ['NODE_ENV', 'DATABASE_PATH', 'APP_ORIGIN', 'OTP_SECRET']
    .map(key => [key, process.env[key]]);
  t.after(() => {
    for (const [key, value] of env) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });

  process.env.NODE_ENV = 'test';
  process.env.DATABASE_PATH = ':memory:';
  process.env.APP_ORIGIN = 'http://localhost:3000';
  process.env.OTP_SECRET = randomBytes(32).toString('hex');

  const { default: handler } = await import('../api/index.mjs');
  const server = createServer(handler);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');

  try {
    const response = await fetch('http://127.0.0.1:' + server.address().port + '/');
    assert.equal(response.status, 200);
    assert.match(response.headers.get('content-type'), /text\/html/);
    assert.match(await response.text(), /<!doctype html>/i);
  } finally {
    server.close();
    await once(server, 'close');
  }
});
