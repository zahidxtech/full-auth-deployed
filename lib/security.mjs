import { randomBytes, createHash, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { passwordRequirements } from '../public/password-policy.js';

const derive = promisify(scrypt);
const options = { N: 32768, r: 8, p: 3, maxmem: 64 * 1024 * 1024 };
export const token = () => randomBytes(32).toString('hex');
export const digest = value => createHash('sha256').update(value).digest('hex');

export class Problem extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
export function requireThat(condition, status, message) {
  if (!condition) throw new Problem(status, message);
}
export function emailAddress(input) {
  const email = String(input ?? '').trim().toLowerCase();
  requireThat(email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email), 400, 'Enter a valid email address.');
  return email;
}
export function mobileNumber(input) {
  const phone = String(input ?? '').replace(/[\s()-]/g, '');
  const match = /^(?:\+?91)?([6-9]\d{9})$/.exec(phone);
  requireThat(match, 400, 'Enter an Indian mobile number, with or without +91.');
  return '+91' + match[1];
}
export function fullName(input) {
  requireThat(typeof input === 'string' && input.trim().length > 0 && input.trim().length <= 80, 400, 'Enter your first and last name (up to 80 characters each).');
  return input.trim();
}
export function passwordPair(data) {
  requireThat(typeof data.password === 'string', 400, 'Enter a password.');
  const missing = passwordRequirements.filter(rule => !rule.test(data.password));
  if (missing.length) {
    throw new Problem(400, 'Please check these password requirements. ' + missing.map(rule => rule.label).join('. ') + '.');
  }
  requireThat(data.password === data.confirm, 400, 'The passwords must match.');
  return data.password;
}
export async function hashPassword(password) {
  const salt = randomBytes(16).toString('hex');
  const key = await derive(password, salt, 64, options);
  return salt + '.' + key.toString('hex');
}
const dummy = 'a'.repeat(32) + '.' + '0'.repeat(128);
export async function checkPassword(input, stored) {
  if (typeof input !== 'string' || input.length > 128) return false;
  const [salt, key] = (stored || dummy).split('.');
  const candidate = await derive(input, salt, 64, options);
  return timingSafeEqual(candidate, Buffer.from(key, 'hex')) && Boolean(stored);
}
