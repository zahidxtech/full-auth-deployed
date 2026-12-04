import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { randomBytes } from 'node:crypto';
import nodemailer from 'nodemailer';
import { createApp } from '../server.mjs';
import { GoogleOAuthError, providers } from '../lib/providers.mjs';
import { checkPassword, hashPassword } from '../lib/security.mjs';

const oldPassword='TestPass1!', newPassword='NewPass2@';
const pair=password=>({password,confirm:password});
async function fixture(t, profile={ sub:'google-123', email:'test.user@gmail.com', email_verified:true, given_name:'Ari',family_name:'Ray' }) {
  const codes=new Map(), calls=[];
  const config={APP_ORIGIN:'http://localhost:3000', OTP_SECRET:randomBytes(32).toString('hex'),GOOGLE_CLIENT_ID:'test-client', GOOGLE_CLIENT_SECRET:'test-secret'};
  const delivery={
    configured:()=>true,
    usesLocalCode:method=>method==='email',
    async send(method,to,code) { calls.push({method,to,code}); codes.set(to,code || '472159'); },
    async verify(method,to,code) { return codes.get(to)===code; },
    async googleProfile() { return profile; }
  };
  const server=createApp({config,dbPath:':memory:',delivery});
  server.listen(0,'127.0.0.1'); await once(server,'listening');
  t.after(()=>new Promise(resolve=>server.close(resolve)));
  function browser() {
    const jar=new Map();
    async function req(path,data,headers={}) {
      const url='http://127.0.0.1:'+server.address().port+path;
      const response=await fetch(url,{method:data===undefined?'GET':'POST',redirect:'manual',
        headers:{origin:config.APP_ORIGIN,'content-type':'application/json',cookie:[...jar].map(([k,v])=>k+'='+v).join('; '),...headers},
        body:data===undefined?undefined:JSON.stringify(data)});
      for(const line of response.headers.getSetCookie()) {
        const [k,v]=line.split(';')[0].split('='); jar.set(k,v);
      }
      if(response.status===303) return {status:303,location:response.headers.get('location')};
      return {status:response.status,...await response.json()};
    }
    return { req, api:(name,data)=>req('/api/'+name,data) };
  }
  const b=browser();
  async function signup(email='test@example.org') {
    const r=await b.api('signup',{email,first:'Ari',last:'Ray',...pair(oldPassword)});
    assert.equal(r.screen,'code'); assert.equal(r.method,'email');
    assert.equal((await b.api('verify',{code:codes.get(email)})).screen,'phone');
  }
  async function google(client=b) {
    const {redirect}=await client.api('google',{});
    const start=new URL(redirect);
    assert.equal(start.searchParams.get('code_challenge_method'),'S256');
    assert.equal((await client.req('/api/auth/callback/google?code=fixture&state='+start.searchParams.get('state'))).location,'/');
    return (await client.api('state')).screen;
  }
  return {b,browser,codes,calls,signup,google,delivery};
}
test('signup enforces password length, character requirements and confirmation', async t => {
  const { b } = await fixture(t);
  const signup = (password, confirm = password) => b.api('signup', {
    first: 'Ari', last: 'Ray', email: 'length' + password.length + '@example.org', password, confirm
  });
  const invalidPasswords = [
    ['Abcde1!', /8.*25/],
    ['Abcdefghijklmnopqrstuvwxy1!', /8.*25/],
    ['abcdef1!', /uppercase/i],
    ['ABCDEF1!', /lowercase/i],
    ['Abcdefg!', /number|digit/i],
    ['Abcdef1?', /@/],
  ];
  for (const [password, missingRule] of invalidPasswords) {
    const result = await signup(password);
    assert.equal(result.status, 400);
    assert.match(result.error, missingRule);
  }
  assert.match((await signup('Abcdef1!', 'Abcdef2!')).error, /match/);
  assert.equal((await signup('Abcdef1!')).screen, 'code');
  assert.equal((await signup('Abcdefghi?1@')).screen, 'code');
});
test('login password verification accepts passwords created under the previous policy', async () => {
  const password = 'previous lowercase password';
  assert.equal(await checkPassword(password, await hashPassword(password)), true);
});
test('email signup, gated account, SMS verification, both password identifiers, sign-out',async t=>{
  const {b,signup,codes,browser}=await fixture(t);
  await signup();
  assert.equal((await b.api('account')).status,403);
  assert.equal((await b.api('phone',{phone:'98765 43210',method:'sms'})).method,'sms');
  assert.equal((await b.api('verify',{code:'000000'})).status,400);
  assert.equal((await b.api('verify',{code:codes.get('+919876543210')})).screen,'account');
  assert.equal((await b.api('verify',{code:'472159'})).status,410);
  assert.equal((await b.api('account')).email,'test@example.org');
  assert.equal((await b.api('logout',{})).screen,'login');
  for(const identifier of ['TEST@example.org','+91 98765 43210','9876543210']){
    assert.equal((await browser().api('login',{identifier,password:oldPassword})).screen,'account');
  }
});
test('Google onboarding, WhatsApp ownership and return Google sign-in',async t=>{
  const {b,google,codes}=await fixture(t);
  assert.equal(await google(),'phone');
  assert.equal((await b.api('phone',{method:'whatsapp',phone:'9876543210'})).screen,'code');
  assert.equal((await b.api('verify',{code:codes.get('+919876543210')})).screen,'set-password');
  assert.equal((await b.api('set-password',pair(oldPassword))).screen,'account');
  await b.api('logout',{});
  assert.equal(await google(),'account');
});
for(const method of ['email','sms','whatsapp']){
  test('recovery by '+method+' revokes sessions, old password and used reset permission',async t=>{
    const {b,browser,google,codes}=await fixture(t);
    await google(); await b.api('set-password',pair(oldPassword));
    if(method!=='email'){
      // Register a verified mobile in a previous rate-limit window.
      const real=Date.now;
      try {
        Date.now=()=>real()-120000;
        await b.api('phone',{phone:'9876543210',method:'sms'});
        await b.api('verify',{code:codes.get('+919876543210')});
      } finally { Date.now=real; }
    }
    const recovery=browser(), dest=method==='email'?'test.user@gmail.com':'+919876543210';
    assert.equal((await recovery.api('forgot',{identifier:dest,method})).screen,'code');
    assert.equal((await recovery.api('reset-password',pair(newPassword))).status,403);
    assert.equal((await recovery.api('verify',{code:codes.get(dest)})).screen,'reset-password');
    assert.equal((await recovery.api('reset-password',pair(newPassword))).screen,'login');
    assert.equal((await b.api('state')).screen,'login');
    assert.equal((await recovery.api('reset-password',pair(oldPassword))).status,403);
    assert.equal((await recovery.api('login',{identifier:dest,password:oldPassword})).status,401);
    assert.equal((await recovery.api('login',{identifier:dest,password:newPassword})).screen,method==='email'?'phone':'account');
  });
}
test('unknown account recovery, bounded guesses, resend cooldown and origin enforcement',async t=>{
  const {b,calls}=await fixture(t);
  assert.equal((await b.req('/api/forgot',{method:'email',identifier:'missing@example.org'},{origin:'https://elsewhere.example'})).status,403);
  assert.equal((await b.api('forgot',{method:'email',identifier:'missing@example.org'})).screen,'code');
  assert.equal(calls.length,0);
  const waiting = await b.api('resend',{});
  assert.equal(waiting.status,429);
  assert.ok(waiting.retryAfter > 0 && waiting.retryAfter <= 60);
  for(let i=0;i<4;i++) assert.equal((await b.api('verify',{code:'123456'})).status,400);
  const exhausted = await b.api('verify',{code:'123456'});
  assert.equal(exhausted.status,410);
  assert.equal(exhausted.needsNewCode,true);
  assert.equal((await b.api('state')).needsNewCode,true);
  assert.equal((await b.api('verify',{code:'123456'})).status,410);
  const now=Date.now()+61000;
  t.mock.method(Date,'now',() => now);
  assert.equal((await b.api('resend',{})).screen,'code');
  assert.equal(calls.length,0);
});
test('OAuth state is browser-bound and consumed once',async t=>{
  const {b,browser}=await fixture(t);
  const url=new URL((await b.api('google',{})).redirect);
  const path='/api/auth/callback/google?code=test&state='+url.searchParams.get('state');
  assert.match((await browser().req(path)).location,/notice/);
  assert.match((await b.req('/api/auth/callback/google?code=test&state=wrong')).location,/notice/);
  assert.equal((await b.req(path)).location,'/');
  assert.match((await b.req(path)).location,/notice/);
});
test('third-party Google mailbox requires email proof before linking',async t=>{
  const {b,google,codes}=await fixture(t,{sub:'external',email:'ari@example.org',email_verified:true});
  assert.equal(await google(),'code');
  assert.equal((await b.api('account')).status,403);
  assert.equal((await b.api('verify',{code:codes.get('ari@example.org')})).screen,'phone');
});
test('Google links a verified Gmail signup and keeps its password',async t=>{
  const {b,signup,google}=await fixture(t);
  await signup('test.user@gmail.com'); await b.api('logout',{});
  assert.equal(await google(),'phone');
  assert.equal((await b.api('set-password',pair(newPassword))).status,403);
  assert.equal((await b.api('login',{identifier:'test.user@gmail.com',password:oldPassword})).screen,'phone');
});
test('verification uses the issuer of each pending email challenge after a provider switch', async t => {
  const { b, calls, delivery } = await fixture(t);
  const signup = email => b.api('signup', {email, first:'A', last:'B', ...pair(oldPassword)});
  delivery.usesLocalCode = () => false;
  assert.equal((await signup('remote@example.org')).screen, 'code');
  assert.equal(calls[0].code, null);
  delivery.usesLocalCode = () => true;
  assert.equal((await b.api('verify', {code:'472159'})).screen, 'phone');
  await b.api('logout', {});

  assert.equal((await signup('local@example.org')).screen, 'code');
  const localCode = calls[1].code;
  assert.match(localCode, /^\d{6}$/);
  delivery.usesLocalCode = () => false;
  const remoteVerify = t.mock.method(delivery, 'verify', async () => false);
  assert.equal((await b.api('verify', {code:'000000'})).status, 400);
  assert.equal((await b.api('verify', {code:localCode})).screen, 'phone');
  assert.equal(remoteVerify.mock.callCount(), 0);
});
test('resending a Gmail signup code replaces the challenge after the cooldown', async t => {
  const { b, calls, delivery } = await fixture(t);
  const email = 'resend@example.org';
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const remoteVerify = t.mock.method(delivery, 'verify', async () => false);
  const issued = await b.api('signup', {email, first:'A', last:'B', ...pair(oldPassword)});
  assert.equal(issued.resendAfter, 60);
  for (let i = 0; i < 7; i++) assert.equal((await b.api('resend', {})).retryAfter, 60);
  now += 61_000;
  const resent = await b.api('resend', {});
  assert.equal(resent.screen, 'code');
  assert.equal(resent.needsNewCode, false);
  assert.equal(calls.length, 2);
  assert.match(calls[1].code, /^\d{6}$/);
  assert.equal((await b.api('verify', {code:calls[1].code})).screen, 'phone');
  assert.equal(remoteVerify.mock.callCount(), 0);
});
test('expired codes and cancelled challenges cannot complete signup',async t=>{
  const {b,codes}=await fixture(t); const original=Date.now;
  try {
    await b.api('signup',{email:'expired@example.com',first:'A',last:'B',...pair(oldPassword)});
    Date.now=()=>original()+6*60000;
    assert.equal((await b.api('verify',{code:codes.get('expired@example.com')})).status,410);
  } finally { Date.now=original; }
  await b.api('signup',{email:'cancel@example.com',first:'A',last:'B',...pair(oldPassword)});
  assert.equal((await b.api('cancel',{})).screen,'login');
  assert.equal((await b.api('verify',{code:codes.get('cancel@example.com')})).status,410);
});
test('provider adapters send expected requests and bind returned identity',async()=>{
  const requests=[];
  const response=data=>new Response(JSON.stringify(data),{status:200});
  const send=providers({DESCOPE_PROJECT_ID:'project',MC_API_KEY:'sample',MC_PROJECT_ID:'sample',MC_TEMPLATE_ID:'123'},async(url,opts)=>{
    requests.push([String(url),opts]);
    if(String(url).endsWith('parameter-definitions'))return response({responseCode:2000,data:{headers:['body_1','button_1']}});
    if(String(url).endsWith('/single'))return response({responseCode:2000,data:{messageId:'accepted'}});
    if(String(url).includes('/verify/'))return response({sessionJwt:'sample',user:{phone:'+919876543210',verifiedPhone:true}});
    return response({});
  });
  await send.send('sms','+919876543210');
  assert.ok(requests[0][0].endsWith('/signup-in/sms'));
  assert.equal(requests[0][1].headers.Authorization,'Bearer project');
  assert.equal(await send.verify('sms','+919876543210','123456'),true);
  assert.equal(await send.verify('sms','+919999999999','123456'),false);
  await send.send('whatsapp','+919876543210','987123');
  const payload=requests.at(-1)[1].body;
  assert.equal(payload.get('phone_number'),'9876543210');
  assert.equal(payload.get('body_1'),'987123'); assert.equal(payload.get('button_1'),'987123');
});

test('Google token errors give a safe, actionable reason', async () => {
  const adapter = providers({ GOOGLE_CLIENT_ID:'client', GOOGLE_CLIENT_SECRET:'secret' }, async () =>
    Response.json({ error:'invalid_client', error_description:'sensitive upstream detail' }, { status:401 }));
  const original = console.error;
  const messages = [];
  console.error = message => messages.push(message);
  try {
    await assert.rejects(adapter.googleProfile('code', 'verifier', 'http://localhost:3000/api/auth/callback/google'),
      error => error instanceof GoogleOAuthError && /client ID and secret/.test(error.message)
        && !error.message.includes('sensitive upstream detail'));
  } finally {
    console.error = original;
  }
  assert.match(messages[0], /invalid_client/);
  assert.doesNotMatch(messages[0], /sensitive upstream detail/);
});

test('Gmail signup sends one email with a working six-digit code', async t => {
  const { b, delivery } = await fixture(t);
  const settings = { GMAIL_USER: 'sender@example.org', GMAIL_APP_PASSWORD: 'abcd efgh ijkl mnop' };
  const mailbox = nodemailer.createTransport({ streamTransport: true, buffer: true });
  const messages = [];
  const gmail = providers(settings, () => assert.fail('Unexpected external API request'), options => {
    assert.equal(options.host, 'smtp.gmail.com');
    assert.equal(options.port, 465);
    assert.equal(options.secure, true);
    assert.deepEqual(options.auth, { user: settings.GMAIL_USER, pass: 'abcdefghijklmnop' });
    return { async sendMail(message) { messages.push(await mailbox.sendMail(message)); } };
  });
  Object.assign(delivery, gmail);
  const email = 'receiver@example.org';
  assert.equal((await b.api('signup', { email, first:'A', last:'B', ...pair(oldPassword) })).screen, 'code');
  assert.equal(messages.length, 1);
  assert.deepEqual(messages[0].envelope, { from: settings.GMAIL_USER, to: [email] });
  const text = messages[0].message.toString().replace(/=\r?\n/g, '');
  assert.match(text, /multipart\/alternative/i);
  assert.match(text, /Verify your email to finish creating your Zahid X Tech account/);
  assert.match(text, /expires in 5 minutes/);
  const code = text.match(/code is (\d{6})\./)?.[1];
  assert.match(code, /^\d{6}$/);
  assert.equal((await b.api('verify', { code })).screen, 'phone');
  assert.equal((await b.api('verify', { code })).status, 410);
  await assert.rejects(gmail.send('email', 'one@example.org,two@example.org', code));
  assert.equal(messages.length, 1);
});

test('empty Gmail settings keep Descope email and incomplete Gmail settings disable email only', async () => {
  const config = { DESCOPE_PROJECT_ID: 'project' };
  const requests = [];
  const descope = providers(config, async url => {
    requests.push(String(url));
    return Response.json({});
  });
  assert.equal(descope.configured('email'), true);
  assert.equal(descope.usesLocalCode('email'), false);
  await descope.send('email', 'receiver@example.org');
  assert.ok(requests[0].endsWith('/signup-in/email'));
  for (const partial of [{ GMAIL_USER:'sender@example.org' }, { GMAIL_APP_PASSWORD:'abcdefghijklmnop' }]) {
    const incomplete = providers({ ...config, ...partial });
    assert.equal(incomplete.configured('email'), false);
    assert.equal(incomplete.configured('sms'), true);
  }
});

test('Descope SMS accepts an empty delivery response and reports sanitized network and HTTP failures', async () => {
  const config = {DESCOPE_PROJECT_ID:'unit-project'};
  const to = '+919876543210';
  const accepted = providers(config, async () => new Response(null, {status:204}));
  await accepted.send('sms', to);

  const disconnected = providers(config, async () => {
    throw new Error('private transport detail', {cause:{code:'ENOTFOUND'}});
  });
  await assert.rejects(disconnected.send('sms', to), {
    message:'Descope ENOTFOUND. Check DESCOPE_BASE_URL and outbound HTTPS connectivity.'
  });

  const rejected = providers(config, async () => Response.json({
    errorCode:'untrusted ' + to, errorDescription:'private provider detail'
  }, {status:502}));
  await assert.rejects(rejected.send('sms', to), {
    message:'Descope HTTP 502. Check the project delivery settings and Descope audit log.'
  });
});

test('phone setup gives channel guidance while only the server sees safe Descope details', async t => {
  const {b,google,delivery} = await fixture(t);
  await google();
  await b.api('set-password',pair(oldPassword));
  const logs = t.mock.method(console, 'error', () => {});
  const sender = providers({DESCOPE_PROJECT_ID:'unit-project'}, async () => Response.json({
    errorCode:'E061001', errorDescription:'private upstream response including user data'
  }, {status:403}));
  delivery.send = sender.send;
  for (const [hasWhatsApp, phone] of [[false,'9876543210'],[true,'9876543211']]) {
    delivery.configured = method => method === 'sms' || (method === 'whatsapp' && hasWhatsApp);
    const result = await b.api('phone', {method:'sms',phone});
    assert.equal(result.status,503);
    assert.match(result.error,/SMS delivery is unavailable/);
    assert.equal(result.error.includes('WhatsApp'),hasWhatsApp);
    assert.doesNotMatch(result.error,/Descope|403|E061001|private/);
    assert.equal((await b.api('state')).screen,'phone');
  }
  assert.equal(logs.mock.callCount(),2);
  for (const call of logs.mock.calls) {
    assert.deepEqual(call.arguments, [
      'Verification delivery failed (sms). Descope HTTP 403 (E061001). Enable OTP for the selected delivery method in the Descope project.'
    ]);
  }
});

test('SMS recovery returns the same response when delivery fails for a registered phone', async t => {
  const {b,browser,google,delivery} = await fixture(t);
  const phone = '9876543210';
  await google();
  await b.api('set-password',pair(oldPassword));
  await b.api('phone',{method:'sms',phone});
  await b.api('verify',{code:'472159'});
  const now = Date.now() + 61000;
  t.mock.method(Date,'now',() => now);
  t.mock.method(console,'error',() => {});
  delivery.send = async () => { throw new Error('private SMS error'); };
  for (const identifier of [phone,'9876543211']) {
    const result = await browser().api('forgot',{method:'sms',identifier});
    assert.equal(result.status,200);
    assert.equal(result.screen,'code');
    assert.equal(result.error,undefined);
  }
});
