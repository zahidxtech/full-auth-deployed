import { PASSWORD_MIN_LENGTH, PASSWORD_MAX_LENGTH, passwordRequirements } from './password-policy.js';
import { eye, eyeSlash } from './password-icons.js';

const view = document.querySelector('#view');
const feedback = document.querySelector('#feedback');
const safe = text => String(text ?? '').replace(/[&<>"']/g, char => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' })[char]);
const link = (action, label) => '<button type="button" class="link" data-action="' + action + '">' + label + '</button>';
const foot = (text, action, label) => '<p class="foot">' + text + ' ' + link(action, label) + '</p>';
const primary = label => '<button class="primary" type="submit">' + label + '</button>';
const googleMark = '<svg class="google-mark" viewBox="0 0 48 48" aria-hidden="true"><path fill="#4285F4" d="M43.6 24.5c0-1.4-.1-2.8-.4-4.1H24v7.8h11a9.4 9.4 0 0 1-4.1 6.2v5.1h6.6c3.9-3.6 6.1-8.8 6.1-15z"/><path fill="#34A853" d="M24 44c5.5 0 10.1-1.8 13.5-4.5l-6.6-5.1c-1.8 1.2-4.1 1.9-6.9 1.9-5.3 0-9.8-3.6-11.4-8.4H5.8v5.3A20 20 0 0 0 24 44z"/><path fill="#FBBC05" d="M12.6 27.9a12 12 0 0 1 0-7.8v-5.3H5.8a20 20 0 0 0 0 18.4z"/><path fill="#EA4335" d="M24 11.7c3 0 5.7 1 7.8 3l5.8-5.8A19.2 19.2 0 0 0 24 4 20 20 0 0 0 5.8 14.8l6.8 5.3c1.6-4.8 6.1-8.4 11.4-8.4z"/></svg>';
const google = '<div class="divider"><span>or continue with</span></div><button class="google" type="button" data-action="google">' + googleMark + '<span>Continue with Google</span></button>';
const form = (route, contents, label) => '<form data-route="' + route + '" novalidate>' + contents + primary(label) + '</form>';
const passwordIcon = icon => {
  const [width, height, , , path] = icon;
  return '<svg aria-hidden="true" viewBox="0 0 ' + width + ' ' + height + '" focusable="false"><path d="' + path + '"></path></svg>';
};
function field(name, label, type, autocomplete, placeholder = '', extra = '', help = '') {
  if (name === 'code') {
    return '<div class="field otp-field"><label for="code">' + label + '</label><input class="otp-value" id="code" name="code" type="text" autocomplete="one-time-code" inputmode="numeric" maxlength="6" minlength="6" pattern="[0-9]{6}" required aria-label="Six-digit verification code"><div class="otp-boxes" role="group" aria-label="Enter six-digit verification code">' + Array.from({length:6},(_,i)=>'<input class="otp-digit" type="text" inputmode="numeric" maxlength="1" pattern="[0-9]" aria-label="Digit '+(i+1)+' of 6" data-otp-index="'+i+'" autocomplete="off">').join('') + '</div></div>';
  }
  const description = help ? ' aria-describedby="' + name + '-hint"' : '';
  const isNewPassword = autocomplete === 'new-password';
  const isPassword = type === 'password';
  const toggle = isPassword
    ? `<button type="button" class="password-visibility" data-action="toggle-password" aria-controls="${name}" aria-label="Show ${name === 'confirm' ? 'password confirmation' : 'password'}" aria-pressed="false">${passwordIcon(eye)}</button>`
    : '';
  const typingOptions = isNewPassword ? ' spellcheck="false" autocapitalize="none"' : '';
  if (type === 'tel') {
    return '<div class="field phone-field"><label for="' + name + '">' + label + '</label><div class="phone-control"><span class="phone-prefix" aria-hidden="true">+91</span><input id="' + name + '" name="' + name + '" type="tel" autocomplete="' + autocomplete + '" placeholder="98765 43210" inputmode="numeric" maxlength="10" minlength="10" pattern="[0-9]{10}" required ' + extra + '></div>' + help + '</div>';
  }
  return '<div class="field' + (isPassword ? ' password-field' : '') + '"><label for="' + name + '">' + label + '</label><input id="' + name + '" name="' + name + '" type="' + type + '" autocomplete="' + autocomplete + '" placeholder="' + placeholder + '" required ' + extra + description + typingOptions + '>' + toggle + help + '</div>';
}
const confirmRule = 'Enter the same password again.';
const passwordSummary = '8–25 characters, no spaces, including an uppercase letter, a lowercase letter, a number and a special character (@ # $ % & * !).';
const checklist = '<p id="password-hint" class="password-summary" aria-live="polite">' + passwordSummary + '</p>';
const remember = '<label class="remember-option"><input id="remember-me" type="checkbox" checked><span>Remember me</span></label>';
const pair = () => field('password', 'Password', 'password', 'new-password', '', `minlength="${PASSWORD_MIN_LENGTH}" maxlength="${PASSWORD_MAX_LENGTH}"`, checklist)
  + field('confirm', 'Confirm password', 'password', 'new-password', '', '', '<p id="confirm-hint" class="field-hint" aria-live="polite"></p>');
const email = () => field('email','Email address','email','email','you@example.com','maxlength="254"');
const phone = (name = 'phone') => field(name,'Mobile number (+91)','tel','tel','98765 43210');
function maskDestination(destination, method) {
  if (method === 'email') {
    const [local = '', domain = ''] = String(destination || '').split('@');
    const visibleStart = local.slice(0, 3), visibleEnd = local.slice(-4);
    const hiddenLength = Math.max(0, local.length - visibleStart.length - visibleEnd.length);
    return visibleStart + '•'.repeat(Math.max(3, hiddenLength)) + visibleEnd + '@' + domain;
  }
  const digits = String(destination || '').replace(/\D/g, '');
  const hasIndiaCode = digits.startsWith('91') && digits.length > 10;
  const country = hasIndiaCode ? '+91 ' : '+';
  const national = hasIndiaCode ? digits.slice(2) : digits;
  return country + national.slice(0, 2) + '•'.repeat(Math.max(3, national.length - 4)) + national.slice(-2);
}
const methods = (items, selected) => '<fieldset><legend>Send code by</legend><div class="choices">' +
  items.map(([id, label]) => '<label class="choice"><input type="radio" name="method" value="' + id + '"' + (selected === id ? ' checked' : '') + '><span>' + label + '</span></label>').join('') + '</div></fieldset>';
const phoneMethods = [['sms','SMS'],['whatsapp','WhatsApp']];
let current = { screen: 'login' };
let busy = false;
let cooldownTimer;
function refreshButtons() {
  clearTimeout(cooldownTimer);
  let waiting = false;
  for (const button of view.querySelectorAll('button')) {
    const seconds = Math.max(0, Math.ceil(((Number(button.dataset.readyAt) || 0) - Date.now()) / 1000));
    button.disabled = busy || seconds > 0;
    if (!button.dataset.readyAt) continue;
    if (seconds) {
      waiting = true;
      const clock = Math.floor(seconds / 60) + ':' + String(seconds % 60).padStart(2, '0');
      button.textContent = button.dataset.label + ' (' + clock + ')';
    } else {
      button.textContent = button.dataset.label;
      delete button.dataset.readyAt;
      delete button.dataset.label;
    }
  }
  if (waiting) cooldownTimer = setTimeout(refreshButtons, 1000);
}
function startCooldown(button, seconds) {
  button.dataset.label ??= button.textContent;
  button.dataset.readyAt = Date.now() + seconds * 1000;
  refreshButtons();
}
function show(s, moveFocus = true) {
  current = s;
  let title, intro, content, group = 'Account access';
  const welcomeTitle = document.getElementById('welcome-title');
  const welcomeCopy = document.getElementById('welcome-copy');
  switch (s.screen) {
    case 'signup':
      group='Account setup'; title='Create an account'; intro='Use your email to get started.';
      content=form('signup','<div class="row">' + field('first','First name','text','given-name','','maxlength="80"') + field('last','Last name','text','family-name','','maxlength="80"') + '</div>' + email() + pair(),'Create account') + google + foot('Already have an account?','login','Sign in'); break;
    case 'forgot': {
      group='Account recovery'; title='Forgot password?'; intro='Choose where to receive your recovery code.';
      const method=s.method || 'email';
      const input=method==='email' ? field('identifier','Registered email','email','email','you@example.com') : phone('identifier');
      content=form('forgot',methods([['email','Email'],...phoneMethods],method)+input,'Send recovery code') + foot('','login','Back to sign in'); break;
    }
    case 'phone':
      group='Account setup'; title='Verify your mobile'; intro='Verify your number to use it for sign-in and password recovery.';
      content=form('phone',phone()+methods(phoneMethods,'sms'),'Send verification code') + foot('','logout','Sign out'); break;
    case 'set-password':
      group='Account setup'; title='Set your password'; intro='Your mobile is verified. You can use this password or Google next time you sign in.';
      content=form('set-password',pair(),'Save password') + foot('','logout','Sign out'); break;
    case 'reset-password':
      group='Account recovery'; title='Choose a new password'; intro='Use a new password for your account.';
      content=form('reset-password',pair(),'Save new password') + foot('','cancel','Cancel recovery'); break;
    case 'code': {
      const profileChange = s.purpose?.startsWith('profile-');
      group=s.purpose==='reset'?'Account recovery':profileChange?'Profile update':'Account verification';
      if (s.needsNewCode) {
        title='Get a fresh code'; intro='Request a new verification code to continue.';
        content='<button class="primary" type="button" data-action="resend">Send a new code</button>' + foot('','cancel','Go back');
        break;
      }
      const channel={ email:'email', sms:'SMS', whatsapp:'WhatsApp' }[s.method];
      title='Enter your code'; intro=profileChange
        ? 'A six-digit code was sent to '+maskDestination(s.destination,s.method)+'. Verify '+(s.purpose.endsWith('-old')?'your current contact first.':'this new contact to finish the update.')
        : s.purpose==='reset'
          ? 'OTP sent successfully to '+maskDestination(s.destination,s.method)+'. Check your '+channel+' for the six-digit code.'
          : 'Enter the six-digit code sent to '+s.destination+' by '+channel+'.';
      content=form('verify',field('code','Verification code','text','one-time-code','000000','inputmode="numeric" maxlength="6" minlength="6" pattern="[0-9]{6}"'),'Verify code') +
        foot('','resend','Send a new code') + foot('','cancel','Go back'); break;
    }
    case 'account': {
      group='Your account'; title=s.first?'Welcome, '+s.first+'.':'Welcome back.'; intro='You’re signed in.';
      content='<div class="account-heading"><h2>Profile details</h2><button type="button" class="quiet" data-action="edit-profile" aria-expanded="false">Edit</button></div><dl><dt>Name</dt><dd>'+safe([s.first,s.last].filter(Boolean).join(' ') || '—')+'</dd><dt>Email</dt><dd>'+safe(s.email)+'</dd><dt>Verified mobile</dt><dd>'+safe(s.phone)+'</dd><dt>Sign-in methods</dt><dd>Password'+(s.google?' and Google':'')+'</dd></dl><section class="profile-editor" hidden><h2>Edit profile</h2>'+form('profile/name','<div class="row">'+field('first','First name','text','given-name','First name','maxlength="80"')+field('last','Last name','text','family-name','Last name','maxlength="80"')+'</div>','Save name')+form('profile/contact','<input type="hidden" name="type" value="email">'+field('replacement','New email address','email','email','you@example.com','maxlength="254"'),'Verify email change')+form('profile/contact','<input type="hidden" name="type" value="phone">'+phone('replacement'),'Verify mobile change')+'</section><button type="button" class="quiet" data-action="logout">Sign out</button>'; break;
    }
    default:
      title='Welcome back'; intro='Sign in with your email or mobile number.';
      content=form('login',field('identifier','Email or mobile number','text','username','Email or mobile number') + field('password','Password','password','current-password','Password','maxlength="128"') + '<div class="login-options">'+remember+link('forgot','Forgot password?')+'</div>','Login') + google + foot('Don\'t have an account?','signup','Create account');
  }
  const welcomeByScreen = {
    signup: ['Join Zahid X Tech!', 'Create your account and start your journey with us.'],
    forgot: ['Welcome Back!', 'Recover access to your Zahid X Tech account.'],
    'reset-password': ['Choose a New Password', 'Secure your Zahid X Tech account with a new password.'],
    'set-password': ['Secure Your Account', 'Set your password to complete account setup.'],
    phone: ['One Quick Step!', 'Verify your mobile to keep your account safe.'],
    code: ['Check Your Inbox', 'Enter your verification code to continue securely.'],
    account: ['Welcome to Zahid X Tech!', 'Your account is ready. Pick up where you left off.']
  };
  const welcome = welcomeByScreen[s.screen] || ['Welcome Back!', 'Sign in to your Zahid X Tech account to continue your journey with us.'];
  welcomeTitle.innerHTML = safe(welcome[0]) + (s.screen === 'login' || !s.screen ? ' <span aria-hidden="true">👋</span>' : '');
  welcomeCopy.textContent = welcome[1];
  document.querySelector('.shell').classList.toggle('signup-layout', s.screen === 'signup');
  document.body.classList.toggle('signup-page', s.screen === 'signup');
  const pageTitle = s.screen === 'account' ? 'Dashboard'
    : s.screen === 'code' ? (s.purpose === 'reset' ? 'Verify recovery code'
      : s.purpose?.startsWith('profile-') ? 'Verify profile change' : 'Verify email code')
    : ({ login:'Sign in', signup:'Create account', forgot:'Forgot password', phone:'Verify mobile',
      'set-password':'Set password', 'reset-password':'Reset password' }[s.screen] || 'Sign in');
  document.title=pageTitle+' | Zahid X Tech';
  view.innerHTML='<h1 id="title" tabindex="-1">'+safe(title)+'</h1><p class="intro">'+safe(intro)+'</p>'+content;
  const rememberBox = view.querySelector('#remember-me');
  if (rememberBox) {
    rememberBox.checked = localStorage.getItem('zxt-remember-login') !== 'false';
    rememberBox.addEventListener('change', () => localStorage.setItem('zxt-remember-login', String(rememberBox.checked)));
  }
  clearTimeout(cooldownTimer);
  if (s.screen === 'code' && s.resendAfter > 0) {
    startCooldown(view.querySelector('[data-action="resend"]'), s.resendAfter);
  }
  feedback.textContent=s.message || '';
  if(moveFocus) document.querySelector('#title').focus({preventScroll:true});
}
async function api(route, data) {
  const response = await fetch('/api/'+route, data === undefined ? {} : {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});
  const result = await response.json();
  if (response.status === 429 && result.retryAfter > 0) return result;
  if (response.status === 410 && result.screen === 'code' && result.needsNewCode) return result;
  if (!response.ok) throw new Error(result.error || 'Please try again.');
  return result;
}
async function perform(route, data, button) {
  if (busy || button.disabled) return;
  busy=true; feedback.textContent='Please wait…';
  refreshButtons();
  try {
    const next=await api(route,data);
    if (next.retryAfter) {
      startCooldown(button, next.retryAfter);
      feedback.textContent='';
      return;
    }
    if (next.redirect) { location.assign(next.redirect); return; }
    show(next);
    if(route==='resend') feedback.textContent='New code requested.';
  } catch (error) { feedback.textContent=error.message; }
  finally { busy=false; refreshButtons(); }
}
function setPasswordError(input, message) {
  input.setCustomValidity(message);
  if (input.value) input.setAttribute('aria-invalid', String(Boolean(message)));
  else input.removeAttribute('aria-invalid');
}
function lengthDetail(length) {
  if (!length) return '';
  if (length < PASSWORD_MIN_LENGTH) return ` (add ${PASSWORD_MIN_LENGTH - length} more)`;
  if (length > PASSWORD_MAX_LENGTH) return ` (remove ${length - PASSWORD_MAX_LENGTH})`;
  return '';
}
function updatePasswordHints(form) {
  const { password, confirm } = form.elements;
  const missing = passwordRequirements.filter(rule => !rule.test(password.value)).map(rule =>
    rule.id === 'length' ? rule.label + lengthDetail(password.value.length) : rule.label);
  const summary = document.getElementById('password-hint');
  const message = !password.value ? passwordSummary : missing.length
    ? 'Still needed: ' + missing.join(', ') + '.'
    : 'Password requirements met.';
  if (summary.textContent !== message) summary.textContent = message;
  setPasswordError(password, password.value && missing.length ? 'Still needed: ' + missing.join(', ') + '.' : '');

  const mismatch = confirm.value !== '' && password.value !== confirm.value;
  const matchHint = mismatch ? 'The passwords must match.' : 'Passwords match.';
  setPasswordError(confirm, mismatch ? matchHint : '');
  const hint = document.getElementById('confirm-hint');
  const confirmMessage = confirm.value ? matchHint : '';
  if (hint.textContent !== confirmMessage) hint.textContent = confirmMessage;
}
function onPasswordEdit(event) {
  if (event.target.autocomplete === 'new-password') updatePasswordHints(event.target.form);
}
view.addEventListener('input', onPasswordEdit);
view.addEventListener('change', onPasswordEdit);
view.addEventListener('input', event => {
  if (event.target.matches('input[type="tel"]')) {
    const input = event.target;
    const start = input.selectionStart;
    const removedBefore = input.value.slice(0, start).replace(/[0-9]/g, '').length;
    input.value = input.value.replace(/[^0-9]/g, '').slice(0, 10);
    const position = Math.max(0, start - removedBefore);
    input.setSelectionRange(position, position);
  }
  const f = event.target.form;
  if (f?.classList.contains('was-validated') && f.checkValidity()) {
    f.classList.remove('was-validated');
    feedback.textContent = '';
  }
});
view.addEventListener('submit', event => {
  event.preventDefault();
  const f=event.target, data=Object.fromEntries(new FormData(f));
  f.classList.add('was-validated');
  if (!f.checkValidity()) {
    const invalid = f.querySelector(':invalid');
    feedback.textContent = invalid?.validity.valueMissing
      ? 'Please fill in the required fields to continue.'
      : invalid?.validationMessage || 'Please check the highlighted field.';
    invalid?.focus();
    return;
  }
  if (f.elements.confirm) {
    updatePasswordHints(f);
    if (!f.checkValidity()) {
      const invalid = f.querySelector(':invalid');
      feedback.textContent = invalid?.validationMessage || 'Please check the highlighted password requirements.';
      invalid?.focus();
      return;
    }
  }
  perform(f.dataset.route,data,f.querySelector('button[type="submit"]'));
});
view.addEventListener('click',event=>{
  const button=event.target.closest('[data-action]'); if(!button || busy) return;
  const action=button.dataset.action;
  if (action === 'toggle-password') {
    const input = document.getElementById(button.getAttribute('aria-controls'));
    const reveal = input.type === 'password';
    input.type = reveal ? 'text' : 'password';
    button.innerHTML = passwordIcon(reveal ? eyeSlash : eye);
    button.setAttribute('aria-label', (reveal ? 'Hide ' : 'Show ') + (input.name === 'confirm' ? 'password confirmation' : 'password'));
    button.setAttribute('aria-pressed', String(reveal));
    return;
  }
  if (action === 'edit-profile') {
    const editor = view.querySelector('.profile-editor');
    const open = editor.hidden;
    editor.hidden = !open;
    button.setAttribute('aria-expanded', String(open));
    button.textContent = open ? 'Done' : 'Edit';
    return;
  }
  if(['login','signup','forgot'].includes(action)) return show({screen:action});
  perform(action,{},button);
});
view.addEventListener('change',event=>{
  if(current.screen!=='forgot' || event.target.name!=='method') return;
  const id=view.querySelector('#identifier');
  const oldPhone=id.type==='tel', value=id.value, method=event.target.value;
  show({screen:'forgot',method},false);
  if(oldPhone && method!=='email') view.querySelector('#identifier').value=value;
  view.querySelector('input[value="'+method+'"]').focus();
});
function syncOtp(from) {
  const digits = [...view.querySelectorAll('.otp-digit')];
  const value = digits.map(input => input.value).join('').slice(0, 6);
  const hidden = view.querySelector('.otp-value');
  if (!hidden) return;
  hidden.value = value;
  hidden.setCustomValidity(value.length === 6 ? '' : 'Enter all six digits.');
  hidden.setAttribute('aria-invalid', String(value.length !== 6));
  if (from && from.value && from.dataset.otpIndex !== '5') digits[Number(from.dataset.otpIndex) + 1]?.focus();
  if (from && !from.value && from.dataset.otpIndex !== '0') digits[Number(from.dataset.otpIndex) - 1]?.focus();
}
view.addEventListener('input', event => {
  if (!event.target.matches('.otp-digit')) return;
  event.target.value = event.target.value.replace(/\D/g, '').slice(-1);
  syncOtp(event.target);
});
view.addEventListener('keydown', event => {
  if (!event.target.matches('.otp-digit') || event.key !== 'Backspace' || event.target.value) return;
  const previous = view.querySelector('.otp-digit[data-otp-index="' + (Number(event.target.dataset.otpIndex) - 1) + '"]');
  if (previous) { previous.value = ''; previous.focus(); syncOtp(); }
});
view.addEventListener('paste', event => {
  if (!event.target.matches('.otp-digit')) return;
  const value = event.clipboardData.getData('text').replace(/\D/g, '').slice(0, 6);
  if (!value) return;
  event.preventDefault();
  const digits = [...view.querySelectorAll('.otp-digit')];
  [...value].forEach((digit, i) => { if (digits[i]) digits[i].value = digit; });
  syncOtp();
  digits[Math.min(value.length, 5)]?.focus();
});
try { show(await api('state'),false); }
catch { show({screen:'login',message:'Could not load your session. Please try again.'},false); }
const notice=new URLSearchParams(location.search).get('notice');
if(notice){ feedback.textContent=notice; history.replaceState(null,'','/'); }
