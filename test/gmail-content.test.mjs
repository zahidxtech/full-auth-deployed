import test from 'node:test';
import assert from 'node:assert/strict';
import { gmailOtp } from '../lib/gmail.mjs';

test('Gmail messages explain the requested action in both email formats', async () => {
  const config = {
    GMAIL_USER: 'sender@example.org', GMAIL_APP_PASSWORD: 'abcd efgh ijkl mnop',
    OTP_WHATSAPP_URL: 'https://wa.me/911234567890',
    OTP_LINKEDIN_URL: 'https://www.linkedin.com/company/example',
    OTP_INSTAGRAM_URL: 'https://www.instagram.com/example/'
  };
  let message;
  const sender = gmailOtp(config, () => ({ async sendMail(mail) { message = mail; } }));
  for (const [purpose, expectedSubject, expectedAction] of [
    ['signup', 'Verify your email to finish creating your Zahid X Tech account', /Welcome to Zahid X Tech/i],
    ['reset', 'Reset your Zahid X Tech password with this one-time code', /reset the password/i],
    ['google-email', 'Verify your email to continue with Google on Zahid X Tech', /with Google/i]
  ]) {
    await sender.send('reader@example.org', '123456', purpose);
    assert.equal(message.subject, expectedSubject);
    assert.equal(message.from.name, 'Zahid X Tech - OTP');
    assert.match(message.html, /cid:zahid-x-tech-logo@otp/);
    assert.doesNotMatch(message.html, /<h1\b/i);
    assert.ok(!message.text.includes(expectedSubject));
    assert.equal(message.attachments.length, 4);
    assert.equal(message.attachments[0].contentType, 'image/png');
    for (const attachment of message.attachments) assert.ok(attachment.content.length > 0);
    for (const platform of ['whatsapp', 'linkedin', 'instagram']) {
      assert.match(message.html, new RegExp(`cid:${platform}-icon@otp`));
    }
    for (const url of [config.OTP_WHATSAPP_URL, config.OTP_LINKEDIN_URL, config.OTP_INSTAGRAM_URL]) {
      assert.ok(message.html.includes(url));
      assert.ok(message.text.includes(url));
    }
    for (const part of [message.text, message.html]) {
      assert.match(part, expectedAction);
      assert.match(part, /123456/);
      assert.match(part, /expires in 5 minutes/);
      assert.match(part, /most recent code/);
    }
  }
});
