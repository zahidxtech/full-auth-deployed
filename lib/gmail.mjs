import nodemailer from 'nodemailer';
import { readFileSync } from 'node:fs';

const logo = readFileSync(new URL('../assets/zahid-x-tech-logo.png', import.meta.url));
const logoCid = 'zahid-x-tech-logo@otp';
const socialIcons = Object.fromEntries(['whatsapp', 'linkedin', 'instagram'].map(name => [name, {
  cid: `${name}-icon@otp`, content: readFileSync(new URL(`../assets/${name}.png`, import.meta.url))
}]));

function isMailbox(address) {
  return typeof address === 'string' && address.length <= 254
    && /^[^\s@]+@[^\s@]+\.[^\s@]+$/u.test(address)
    && !/[\x00-\x1f\x7f<>,;:"()\\\[\]]/u.test(address);
}

function socialUrl(value) {
  try {
    const url = new URL(String(value || '').trim());
    return url.protocol === 'https:' ? url.href.replace(/&/g, '&amp;').replace(/"/g, '&quot;') : '';
  } catch { return ''; }
}

function verificationMessage(code, purpose, config) {
  let subject = 'Verify your Zahid X Tech email address';
  let instruction = 'Enter this one-time code on the verification screen to continue securely.';
  let nextStep = 'Once your email is confirmed, you can continue where you left off.';
  if (purpose === 'signup') {
    subject = 'Verify your email to finish creating your Zahid X Tech account';
    instruction = 'Welcome to Zahid X Tech. Enter this one-time code on the verification screen to confirm your email address.';
    nextStep = 'After verification, you can finish setting up your account and continue to mobile verification.';
  } else if (purpose === 'reset') {
    subject = 'Reset your Zahid X Tech password with this one-time code';
    instruction = 'We received a request to reset the password for your Zahid X Tech account. Enter this code on the recovery screen.';
    nextStep = 'After the code is accepted, you can choose a new password for your account.';
  } else if (purpose === 'google-email') {
    subject = 'Verify your email to continue with Google on Zahid X Tech';
    instruction = 'To continue signing in with Google, confirm that you can access this email address by entering the code below.';
    nextStep = 'Return to the verification screen to finish connecting your Google sign-in.';
  } else if (purpose === 'profile-email-old') {
    subject = 'Confirm your current email - Zahid X Tech';
    instruction = 'A request was made to change the email address on your Zahid X Tech account. Enter this code to confirm that you can access your current email address.';
    nextStep = 'After this step, we will send a separate code to the new email address. Your account email will change only after both addresses are verified.';
  } else if (purpose === 'profile-email-new') {
    subject = 'Verify your new email - Zahid X Tech';
    instruction = 'Enter this code to verify the new email address you requested for your Zahid X Tech account.';
    nextStep = 'Once verified, this address will replace the email currently saved on your account. If you did not request this change, you can ignore this message.';
  }

  const expiry = 'This code expires in 5 minutes.';
  const resend = 'If you request another email, use the most recent code. If this code expires, return to the app and request a new one.';
  const security = "Keep this code private. Zahid X Tech will never ask you to share it. If you didn't request this, you can safely ignore this email.";
  const socials = [
    ['WhatsApp', 'whatsapp', '#25d366', socialUrl(config.OTP_WHATSAPP_URL)],
    ['LinkedIn', 'linkedin', '#0a66c2', socialUrl(config.OTP_LINKEDIN_URL)],
    ['Instagram', 'instagram', '#c13584', socialUrl(config.OTP_INSTAGRAM_URL)]
  ];
  const socialText = socials.filter(([, , , url]) => url).map(([name, , , url]) => `${name}: ${url.replace(/&amp;/g, '&')}`).join('\n');
  const socialHtml = socials.map(([name, icon, color, url]) => {
    const content = `<img src="cid:${socialIcons[icon].cid}" width="25" height="25" alt="${name}" style="display:inline-block;width:25px;height:25px;border:0;vertical-align:middle"><span style="padding-left:7px;vertical-align:middle">${name}</span>`;
    return `<td style="padding:5px 4px;white-space:nowrap;font:700 12px/25px Arial,Helvetica,sans-serif;color:${color}">${url ? `<a href="${url}" style="color:${color};text-decoration:none" target="_blank">${content}</a>` : content}</td>`;
  }).join('');
  const text = [instruction, `Your verification code is ${code}.`, expiry, nextStep, resend, security, socialText, 'Zahid X Tech | Swing Your Way'].filter(Boolean).join('\n\n');
  const html = `<!doctype html>
<html lang="en">
  <head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${subject}</title></head>
  <body style="margin:0;padding:0;background-color:#eef3fb;color:#182640;font-family:Arial,Helvetica,sans-serif">
    <div aria-hidden="true" style="display:none;max-height:0;overflow:hidden;mso-hide:all">Your Zahid X Tech verification code expires in 5 minutes.</div>
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background-color:#eef3fb">
      <tr><td align="center" style="padding:36px 12px">
        <!--[if mso]><table role="presentation" width="560" cellspacing="0" cellpadding="0"><tr><td><![endif]-->
        <table role="presentation" width="100%" align="center" cellspacing="0" cellpadding="0" style="max-width:560px;background-color:#ffffff;border:1px solid #dbe5f4;border-radius:18px;text-align:left">
          <tr><td align="center" style="padding:19px 26px 14px;background-color:#ffffff;border-radius:17px 17px 0 0">
            <img src="cid:${logoCid}" width="320" alt="Zahid X Tech — Swing Your Way" style="display:block;width:100%;max-width:320px;height:auto;border:0">
          </td></tr>
          <tr><td style="height:4px;background-color:#0755cd;font-size:1px;line-height:1px">&nbsp;</td></tr>
          <tr><td style="padding:25px 30px 15px">
            <p style="margin:0;color:#42526e;font:16px/1.6 Arial,Helvetica,sans-serif">${instruction}</p>
          </td></tr>
          <tr><td style="padding:10px 30px 12px">
            <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background-color:#edf5ff;border:1px solid #bad6fb;border-radius:12px">
              <tr><td align="center" style="padding:22px 12px;color:#073ca4">
                <p style="margin:0;color:#315c9e;font:700 12px/1.5 Arial,Helvetica,sans-serif;letter-spacing:1.5px;text-transform:uppercase">Your one-time code</p>
                <p dir="ltr" style="margin:8px 0;color:#063aa3;font:700 38px/1.2 'Courier New',monospace;letter-spacing:6px">${code}</p>
                <p style="margin:0;color:#46618a;font:13px/1.5 Arial,Helvetica,sans-serif">${expiry}</p>
              </td></tr>
            </table>
          </td></tr>
          <tr><td style="padding:7px 30px 25px">
            <p style="margin:0 0 12px;color:#42526e;font:15px/1.6 Arial,Helvetica,sans-serif">${nextStep}</p>
            <p style="margin:0;color:#586985;font:13px/1.6 Arial,Helvetica,sans-serif">${resend}</p>
          </td></tr>
          <tr><td style="padding:0 26px 20px;text-align:center">
            <p style="margin:0 0 7px;color:#64748f;font:12px/1.5 Arial,Helvetica,sans-serif">Connect with Zahid X Tech</p>
            <table role="presentation" align="center" cellspacing="0" cellpadding="0"><tr>${socialHtml}</tr></table>
          </td></tr>
          <tr><td style="padding:18px 30px;background-color:#f7faff;border-top:1px solid #dbe5f4;border-radius:0 0 17px 17px">
            <p style="margin:0 0 10px;color:#435575;font:13px/1.6 Arial,Helvetica,sans-serif">${security}</p>
            <p style="margin:0;color:#073ca4;font:700 13px/1.5 Arial,Helvetica,sans-serif">Zahid X Tech <span style="color:#8294b2;font-weight:400">| Swing Your Way</span></p>
          </td></tr>
        </table>
        <!--[if mso]></td></tr></table><![endif]-->
      </td></tr>
    </table>
  </body>
</html>`;
  return { subject, text, html, attachments: [
    { filename: 'zahid-x-tech-logo.png', content: logo, contentType: 'image/png', cid: logoCid, contentDisposition: 'inline' },
    ...Object.entries(socialIcons).map(([name, icon]) => ({ filename: `${name}.png`, content: icon.content, contentType: 'image/png', cid: icon.cid, contentDisposition: 'inline' }))
  ] };
}

export function gmailOtp(config, createTransport = nodemailer.createTransport) {
  const user = (config.GMAIL_USER || '').trim();
  const pass = (config.GMAIL_APP_PASSWORD || '').replace(/\s/g, '');
  if (!user && !pass) return null;

  const configured = isMailbox(user) && /^[a-z0-9]{16}$/i.test(pass);
  const transport = configured && createTransport({
    host: 'smtp.gmail.com', port: 465, secure: true,
    auth: { user, pass },
    connectionTimeout: 12000, greetingTimeout: 12000, socketTimeout: 15000
  });
  return {
    configured,
    async send(to, code, purpose) {
      if (!transport) throw new Error('Complete the Gmail OTP settings.');
      if (!isMailbox(to) || typeof code !== 'string' || !/^\d{6}$/.test(code)) {
        throw new Error('Invalid email verification message.');
      }
      await transport.sendMail({
        from: { name: 'Zahid X Tech - OTP', address: user }, to: { address: to, name: '' },
        envelope: { from: user, to: [to] },
        ...verificationMessage(code, purpose, config)
      });
    }
  };
}
