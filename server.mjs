import { createServer } from 'node:http';
import { createHash, createHmac, randomInt, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { faEye, faEyeSlash } from '@fortawesome/free-solid-svg-icons';
import { DescopeError, GoogleOAuthError, providers } from './lib/providers.mjs';
import { openStore } from './lib/store.mjs';
import { Problem, requireThat, token, digest, fullName, emailAddress, mobileNumber, passwordPair, hashPassword, checkPassword } from './lib/security.mjs';

const minute = 60_000;
const hour = 60 * minute;
const callback = '/api/auth/callback/google';
const assets = new Map([
  ['/', ['text/html', readFileSync(new URL('./public/index.html', import.meta.url))]],
  ['/app.js', ['text/javascript', readFileSync(new URL('./public/app.js', import.meta.url))]],
  ['/password-policy.js', ['text/javascript', readFileSync(new URL('./public/password-policy.js', import.meta.url))]],
  ['/password-icons.js', ['text/javascript', Buffer.from(
    'export const eye = ' + JSON.stringify(faEye.icon) + ';\n'
    + 'export const eyeSlash = ' + JSON.stringify(faEyeSlash.icon) + ';\n'
  )]],
  ['/signup-key.png', ['image/png', readFileSync(new URL('./public/signup-key.png', import.meta.url))]],
  ['/login-workspace.png', ['image/png', readFileSync(new URL('./public/login-workspace.png', import.meta.url))]],
  ['/left-panel-image.png', ['image/png', readFileSync(new URL('./public/left-panel-image.png', import.meta.url))]],
  ['/favicon.png', ['image/png', readFileSync(new URL('./public/favicon.png', import.meta.url))]],
  ['/apple-touch-icon.png', ['image/png', readFileSync(new URL('./public/apple-touch-icon.png', import.meta.url))]],
  ['/style.css', ['text/css', readFileSync(new URL('./public/style.css', import.meta.url))]]
]);
const otpKinds = ['signup', 'phone', 'reset', 'google-email', 'profile-email-old', 'profile-email-new', 'profile-phone-old', 'profile-phone-new'];
const unavailable = 'OTP service is unavailable. Please try again later.';
const invalidFlow = 'This request expired or was already used. Start again.';
const readyUser = u => Boolean(u?.password && u?.phone);

export function createApp({ config, dbPath, store: configuredStore, delivery = providers(config) }) {
  const origin = new URL(config.APP_ORIGIN).origin;
  const secure = origin.startsWith('https:');
  requireThat(secure || ['localhost', '127.0.0.1', '[::1]'].includes(new URL(origin).hostname), 500, 'Use HTTPS for a public origin.');
  requireThat(/^[a-f0-9]{64}$/i.test(config.OTP_SECRET || ''), 500, 'Run npm run setup to generate OTP_SECRET.');
  const { db, run, one, limit, transact, cleanup } = configuredStore || openStore(dbPath);
  const otpHash = (id, code) => createHmac('sha256', Buffer.from(config.OTP_SECRET, 'hex')).update(id + ':' + code).digest('hex');
  const lookup = async (dest, method) => method === 'email'
    ? one('SELECT * FROM users WHERE email=?', dest) : one('SELECT * FROM users WHERE phone=?', dest);
  const redirectUri = origin + callback;
  const googleReady = Boolean(config.GOOGLE_CLIENT_ID && config.GOOGLE_CLIENT_SECRET);

  const server = createServer(async (req, res) => {
    const path = new URL(req.url, origin);
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Content-Security-Policy', "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'");
    const cookies = new Map((req.headers.cookie || '').split(';').map(s => s.trim().split('=')));
    const cookieId = name => digest(cookies.get(name) || '');
    function cookie(name, value, age) {
      const header = name + '=' + value + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=' + age + (secure ? '; Secure' : '');
      const old = res.getHeader('Set-Cookie') || [];
      res.setHeader('Set-Cookie', [...old.filter(c => !c.startsWith(name + '=')), header]);
      cookies.set(name, value);
    }
    function reply(data, status = 200) {
      res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(data));
    }
    function redirect(to) { res.writeHead(303, { Location: to }); res.end(); }
    const user = () => one('SELECT u.* FROM users u JOIN sessions s ON s.uid=u.id WHERE s.id=? AND s.expires>?', cookieId('session'), Date.now());
    const flow = () => one('SELECT * FROM flows WHERE id=? AND expires>?', cookieId('flow'), Date.now());
    async function endFlow() {
      await run('DELETE FROM flows WHERE id=?', cookieId('flow'));
      cookie('flow', '', 0);
    }
    async function signIn(uid) {
      await endFlow();
      await run('DELETE FROM sessions WHERE id=?', cookieId('session'));
      const raw = token();
      await run('INSERT INTO sessions VALUES (?,?,?)', digest(raw), uid, Date.now() + 12 * hour);
      cookie('session', raw, 12 * hour / 1000);
    }
    async function newFlow(kind, uid, method, dest, payload = {}, hashCode = null, ttl = 5 * minute) {
      await endFlow();
      const raw = token(), id = digest(raw);
      await run('INSERT INTO flows(id,kind,uid,method,dest,payload,hash,expires) VALUES(?,?,?,?,?,?,?,?)',
        id, kind, uid, method, dest, JSON.stringify(payload), hashCode ? otpHash(id, hashCode) : null, Date.now() + ttl);
      cookie('flow', raw, ttl / 1000);
      return id;
    }
    const ip = req.socket.remoteAddress || 'unknown';
    async function createChallenge(kind, uid, method, dest, payload = {}, hashCode = null) {
      return transact(async () => {
        await limit('send-minute:' + dest, 1, minute);
        await limit('send-hour:' + dest, 6, hour);
        await limit('send-ip:' + ip, 24, hour);
        await limit('send-all', 300, hour);
        await run('DELETE FROM flows WHERE dest=? AND kind IN (\'signup\',\'reset\',\'phone\',\'google-email\')', dest);
        return newFlow(kind, uid, method, dest, payload, hashCode);
      });
    }
    async function issue(kind, uid, method, dest, payload = {}, concealDeliveryFailure = false) {
      let deliveryMessage = unavailable;
      if (method === 'sms') {
        deliveryMessage = 'SMS delivery is unavailable. Check the number and try again later.';
        if (delivery.configured('whatsapp')) deliveryMessage += ' You can also choose WhatsApp.';
      } else if (method === 'email') {
        deliveryMessage = 'Email OTP delivery is unavailable. Check Gmail SMTP or Descope email OTP settings.';
      } else if (method === 'whatsapp') {
        deliveryMessage = 'WhatsApp delivery is unavailable. Check Message Central settings.';
      }
      if (!delivery.configured(method)) {
        if (concealDeliveryFailure) {
          await createChallenge(kind, uid, method, dest, payload);
          return;
        }
        const setupHint = method === 'email' ? ' Set GMAIL_USER and a 16-character GMAIL_APP_PASSWORD, or configure Descope email OTP.'
          : method === 'sms' ? ' Set DESCOPE_PROJECT_ID and enable SMS OTP in Descope.'
            : method === 'whatsapp' ? ' Set MC_API_KEY, MC_PROJECT_ID and MC_TEMPLATE_ID.' : '';
        throw new Problem(503, deliveryMessage + setupHint);
      }
      const localCode = method === 'whatsapp' || (method === 'email' && delivery.usesLocalCode?.(method));
      const code = localCode ? String(randomInt(100000, 1000000)) : null;
      const id = await createChallenge(kind, uid, method, dest, payload, code);
      const send = async () => {
        try { await delivery.send(method, dest, code, kind); }
        catch (error) {
          const detail = error instanceof DescopeError
            ? error.message
            : String(error?.message || 'Unknown provider error').replace(/[\r\n\t]+/g, ' ').replace(/\s+/g, ' ').slice(0, 240);
          console.error('Verification delivery failed (' + method + '). ' + detail);
          if (concealDeliveryFailure) return;
          await run('DELETE FROM flows WHERE id=?', id);
          throw new Problem(503, deliveryMessage);
        }
      };
      await send();
    }
    async function finishGoogle(profile) {
      const email = emailAddress(profile.email);
      const existing = await one('SELECT * FROM users WHERE google=?', profile.sub);
      if (existing) return signIn(existing.id);
      const u = await lookup(email, 'email');
      requireThat(!u?.google, 409, 'Use the sign-in method already linked to this email.');
      if (u) {
        await run('UPDATE users SET google=? WHERE id=?', profile.sub, u.id);
        return signIn(u.id);
      }
      const id = (await run('INSERT INTO users(first,last,email,google) VALUES(?,?,?,?) RETURNING id',
        String(profile.given_name || '').slice(0, 80), String(profile.family_name || '').slice(0, 80), email, profile.sub)).lastInsertRowid;
      await signIn(id);
    }
    async function state() {
      const [f, u] = await Promise.all([flow(), user()]);
      if (f && otpKinds.includes(f.kind)) {
        const cooldown = await one('SELECT expires FROM limits WHERE key=?', 'send-minute:' + f.dest);
        const resendAfter = Math.max(0, Math.ceil(((cooldown?.expires || 0) - Date.now()) / 1000));
        return { screen: 'code', method: f.method, purpose: f.kind, destination: f.dest,
          resendAfter, needsNewCode: f.tries >= 5 };
      }
      if (f?.kind === 'new-password') return { screen: 'reset-password' };
      if (!u) return { screen: 'login' };
      if (u.google && !u.phone) return { screen: 'phone' };
      if (!u.password) return { screen: 'set-password' };
      if (!u.phone) return { screen: 'phone' };
      return { screen: 'account', first: u.first, last: u.last, email: u.email, phone: u.phone, google: Boolean(u.google) };
    }
    try {
      if (req.method === 'GET') {
        if (assets.has(path.pathname)) {
          const [type, bytes] = assets.get(path.pathname);
          res.writeHead(200, { 'Content-Type': type + '; charset=utf-8' }); return res.end(bytes);
        }
        if (path.pathname === '/api/state') return reply(await state());
        if (path.pathname === '/api/account') {
          const account = await user();
          requireThat(readyUser(account), 403, 'Complete sign-in and mobile verification first.');
          const { first, last, email, phone } = account;
          return reply({ first, last, email, phone });
        }
        if (path.pathname === callback) {
          try {
            const f = await flow();
            requireThat(f?.kind === 'oauth', 400, invalidFlow);
            const { state: expected, verifier } = JSON.parse(f.payload);
            requireThat(path.searchParams.get('state') === expected, 400, invalidFlow);
            await endFlow();
            const code = path.searchParams.get('code');
            requireThat(code, 400, 'Google sign-in was cancelled.');
            const profile = await delivery.googleProfile(code, verifier, redirectUri);
            const email = emailAddress(profile.email);
            const linked = await one('SELECT id FROM users WHERE google=?', profile.sub);
            if (linked) await signIn(linked.id);
            else if (email.endsWith('@gmail.com') || profile.hd) await transact(() => finishGoogle(profile));
            else await issue('google-email', null, 'email', email, { sub: profile.sub, email,
              given_name: profile.given_name, family_name: profile.family_name });
            return redirect('/');
          } catch (e) {
            if (!(e instanceof Problem || e instanceof GoogleOAuthError)) {
              console.error('Google sign-in failed at account setup:', e?.name || 'UnknownError');
            }
            const message = e.retryAfter ? 'You can start Google sign-in again in ' + e.retryAfter + ' seconds.'
              : e instanceof Problem || e instanceof GoogleOAuthError ? e.message : 'Google sign-in could not finish. Please try again.';
            return redirect('/?notice=' + encodeURIComponent(message));
          }
        }
        throw new Problem(404, 'Page not found.');
      }
      requireThat(req.method === 'POST' && path.pathname.startsWith('/api/'), 404, 'Page not found.');
      requireThat(req.headers.origin === origin, 403, 'Open the app at the configured address.');
      requireThat(req.headers['content-type']?.split(';')[0] === 'application/json', 415, 'Use JSON.');
      let body = '';
      for await (const chunk of req.setEncoding('utf8')) {
        body += chunk; requireThat(body.length <= 4096, 413, 'Request too large.');
      }
      let data;
      try { data = JSON.parse(body); } catch { throw new Problem(400, 'Invalid request.'); }
      requireThat(data && typeof data === 'object' && !Array.isArray(data), 400, 'Invalid request.');
      const [u, f] = await Promise.all([user(), flow()]);
      switch (path.pathname) {
        case '/api/google': {
          requireThat(googleReady, 503, 'Add the Google OAuth credentials in .env to enable Google sign-in.');
          await limit('google:' + ip, 60, hour);
          const state = token(), verifier = token();
          await newFlow('oauth', null, null, null, { state, verifier }, null, 10 * minute);
          const params = new URLSearchParams({ client_id: config.GOOGLE_CLIENT_ID, redirect_uri: redirectUri,
            response_type: 'code', scope: 'openid email profile', state, prompt: 'select_account',
            code_challenge_method: 'S256', code_challenge: createHash('sha256').update(verifier).digest('base64url') });
          return reply({ redirect: 'https://accounts.google.com/o/oauth2/v2/auth?' + params });
        }
        case '/api/signup': {
          await limit('signup:' + ip, 20, hour);
          const email = emailAddress(data.email), first = fullName(data.first), last = fullName(data.last);
          const password = await hashPassword(passwordPair(data));
          await issue('signup', null, 'email', email, { first, last, password });
          break;
        }
        case '/api/login': {
          const method = String(data.identifier).includes('@') ? 'email' : 'sms';
          const dest = method === 'email' ? emailAddress(data.identifier) : mobileNumber(data.identifier);
          await limit('login-ip:' + ip, 60, 15 * minute);
          await limit('login-id:' + dest, 12, 15 * minute);
          const account = await lookup(dest, method);
          const valid = await checkPassword(data.password, account?.password);
          if (method === 'email' && !account) requireThat(false, 401, 'This email does not exist. Please create an account to get started.');
          if (method === 'email' && !valid) requireThat(false, 401, 'Password does not match. Please check it and try again.');
          requireThat(valid && (await lookup(dest, method))?.password === account.password, 401, 'Email, phone number or password is incorrect.');
          await signIn(account.id);
          break;
        }
        case '/api/set-password': {
          requireThat(u && u.google && !u.password, 403, 'Sign in with Google to finish setup.');
          const password = await hashPassword(passwordPair(data));
          requireThat((await user())?.id === u.id && (await run('UPDATE users SET password=? WHERE id=? AND password IS NULL', password, u.id)).changes, 409, 'Sign in again to continue.');
          await signIn(u.id);
          break;
        }
        case '/api/phone': {
          requireThat(u && (u.password || u.google) && !u.phone, 403, 'Sign in to verify your mobile first.');
          requireThat(['sms', 'whatsapp'].includes(data.method), 400, 'Choose SMS or WhatsApp.');
          const dest = mobileNumber(data.phone);
          requireThat(!(await lookup(dest, 'sms')), 409, 'This number is already linked. Choose another number.');
          await issue('phone', u.id, data.method, dest);
          break;
        }
        case '/api/forgot': {
          const { method } = data;
          requireThat(['email', 'sms', 'whatsapp'].includes(method), 400, 'Choose a recovery method.');
          const dest = method === 'email' ? emailAddress(data.identifier) : mobileNumber(data.identifier);
          const account = await lookup(dest, method);
          if (account) await issue('reset', account.id, method, dest, {}, true);
          else await createChallenge('reset', null, method, dest);
          break;
        }
        case '/api/profile/name': {
          requireThat(readyUser(u), 403, 'Sign in to update your profile.');
          const first = fullName(data.first), last = fullName(data.last);
          requireThat((await user())?.id === u.id, 403, 'Sign in again to continue.');
          await run('UPDATE users SET first=?,last=? WHERE id=?', first, last, u.id);
          break;
        }
        case '/api/profile/contact': {
          requireThat(readyUser(u), 403, 'Sign in to update your profile.');
          requireThat(['email', 'phone'].includes(data.type), 400, 'Choose email or mobile number.');
          const type = data.type;
          const method = type === 'email' ? 'email' : 'sms';
          const current = type === 'email' ? u.email : u.phone;
          requireThat(current, 400, 'Add and verify a mobile number before changing it.');
          const replacement = type === 'email' ? emailAddress(data.replacement) : mobileNumber(data.replacement);
          requireThat(replacement !== current, 400, 'Enter a different ' + (type === 'email' ? 'email address.' : 'mobile number.'));
          requireThat(!(await lookup(replacement, method)), 409, type === 'email'
            ? 'This email is already linked to another account.' : 'This number is already linked to another account.');
          await issue('profile-' + type + '-old', u.id, method, current, { current, replacement });
          break;
        }
        case '/api/resend': {
          requireThat(f && otpKinds.includes(f.kind), 410, invalidFlow);
          if (f.kind === 'phone') requireThat(u?.id === f.uid && !u.phone, 403, 'Sign in again.');
          if (f.kind.startsWith('profile-')) requireThat(u?.id === f.uid, 403, 'Sign in again.');
          if (f.kind === 'reset' && !f.uid) {
            await createChallenge(f.kind, null, f.method, f.dest, JSON.parse(f.payload));
          } else {
            await issue(f.kind, f.uid, f.method, f.dest, JSON.parse(f.payload), f.kind === 'reset');
          }
          break;
        }
        case '/api/verify': {
          requireThat(f && otpKinds.includes(f.kind), 410, invalidFlow);
          requireThat(typeof data.code === 'string' && /^\d{6}$/.test(data.code), 400, 'Enter the six-digit code.');
          await limit('guess-ip:' + ip, 80, hour);
          if (f.kind === 'phone') requireThat(u?.id === f.uid && !u.phone, 403, 'Sign in again.');
          if (f.kind.startsWith('profile-')) requireThat(u?.id === f.uid, 403, 'Sign in again.');
          const attempt = await one('UPDATE flows SET tries=tries+1 WHERE id=? AND tries<5 RETURNING tries', f.id);
          if (!attempt) return reply(await state(), 410);
          let valid = false;
          if (f.kind !== 'reset' || f.uid) {
            if (f.hash) valid = timingSafeEqual(Buffer.from(f.hash, 'hex'), Buffer.from(otpHash(f.id, data.code), 'hex'));
            else {
              try { valid = await delivery.verify(f.method, f.dest, data.code); }
              catch { throw new Problem(503, unavailable); }
            }
          }
          if (!valid && attempt.tries === 5) return reply(await state(), 410);
          requireThat(valid, 400, 'Incorrect or expired code.');
          if (f.kind === 'profile-email-old' || f.kind === 'profile-phone-old') {
            const p = JSON.parse(f.payload), type = f.kind.includes('email') ? 'email' : 'phone';
            const account = await user();
            requireThat(account?.id === f.uid, 403, 'Sign in again.');
            requireThat(account[type] === f.dest, 409, 'Your current contact changed. Start the update again.');
            requireThat(!(await lookup(p.replacement, type === 'email' ? 'email' : 'sms')), 409, type === 'email'
              ? 'This email is already linked to another account.' : 'This number is already linked to another account.');
            await issue('profile-' + type + '-new', f.uid, type === 'email' ? 'email' : 'sms', p.replacement, p);
            return reply(await state());
          }
          await transact(async () => {
            requireThat((await flow())?.id === f.id, 410, invalidFlow);
            const p = JSON.parse(f.payload);
            if (f.kind === 'signup') {
              requireThat(!(await lookup(f.dest, 'email')), 409, 'This email already has an account. Sign in or reset your password.');
              const id = (await run('INSERT INTO users(first,last,email,password) VALUES(?,?,?,?) RETURNING id', p.first, p.last, f.dest, p.password)).lastInsertRowid;
              await signIn(id);
            } else if (f.kind === 'phone') {
              const account = await user();
              requireThat(account?.id === f.uid && !account.phone, 403, 'Sign in again.');
              requireThat(!(await lookup(f.dest, 'sms')), 409, 'This number is already linked.');
              await run('UPDATE users SET phone=? WHERE id=?', f.dest, f.uid);
              await signIn(f.uid);
            } else if (f.kind === 'google-email') await finishGoogle(p);
            else if (f.kind === 'profile-email-new' || f.kind === 'profile-phone-new') {
              const type = f.kind.includes('email') ? 'email' : 'phone';
              const account = await user();
              requireThat(account?.id === f.uid, 403, 'Sign in again.');
              requireThat(account[type] === p.current, 409, 'Your current contact changed. Start the update again.');
              requireThat(!(await lookup(f.dest, type === 'email' ? 'email' : 'sms')), 409, type === 'email'
                ? 'This email is already linked to another account.' : 'This number is already linked to another account.');
              await run(type === 'email' ? 'UPDATE users SET email=? WHERE id=?' : 'UPDATE users SET phone=? WHERE id=?', f.dest, f.uid);
              await endFlow();
            }
            else await newFlow('new-password', f.uid, null, null, {}, null, 10 * minute);
          });
          break;
        }
        case '/api/reset-password': {
          requireThat(f?.kind === 'new-password' && f.uid, 403, 'Verify your recovery code first.');
          const password = await hashPassword(passwordPair(data));
          await transact(async () => {
            requireThat((await flow())?.id === f.id, 410, invalidFlow);
            await run('UPDATE users SET password=? WHERE id=?', password, f.uid);
            await run('DELETE FROM sessions WHERE uid=?', f.uid);
            await run('DELETE FROM flows WHERE uid=?', f.uid);
            await endFlow();
            await run('DELETE FROM sessions WHERE id=?', cookieId('session'));
            cookie('session', '', 0);
          });
          return reply({ screen: 'login', message: 'Password updated. Sign in with your new password.' });
        }
        case '/api/cancel': await endFlow(); break;
        case '/api/logout':
          await endFlow();
          await run('DELETE FROM sessions WHERE id=?', cookieId('session'));
          cookie('session', '', 0); break;
        default: throw new Problem(404, 'Page not found.');
      }
      reply(await state());
    } catch (e) {
      if (e instanceof Problem && e.retryAfter) {
        res.setHeader('Retry-After', String(e.retryAfter));
        return reply({ retryAfter: e.retryAfter }, e.status);
      }
      reply({ error: e instanceof Problem ? e.message : 'The request could not be completed.' }, e instanceof Problem ? e.status : 500);
    }
  });
  const timer = setInterval(() => { Promise.resolve(cleanup()).catch(error => console.error('Database cleanup failed:', error.message)); }, minute).unref();
  server.on('close', () => { clearInterval(timer); void db.close(); });
  return server;
}
