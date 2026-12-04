import { readFileSync, writeFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';

try {
  const example = readFileSync(new URL('./.env.example', import.meta.url), 'utf8');
  const initial = example.replace('OTP_SECRET=', 'OTP_SECRET=' + randomBytes(32).toString('hex'));
  writeFileSync(new URL('./.env', import.meta.url), initial, { flag: 'wx', mode: 0o600 });
  console.log('Created .env. Add your Google, Descope and Message Central settings there.');
} catch (error) {
  if (error.code !== 'EEXIST') throw error;
  console.log('Your existing .env is ready to edit.');
}
