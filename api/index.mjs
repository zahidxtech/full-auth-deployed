import { createConfiguredApp } from '../lib/runtime.mjs';

const server = await createConfiguredApp();

export default function handler(req, res) {
  server.emit('request', req, res);
}
