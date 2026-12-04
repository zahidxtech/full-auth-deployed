import { messageCentral } from './whatsapp.mjs';
import { gmailOtp } from './gmail.mjs';
import { requireThat } from './security.mjs';

const descopeHints = {
  E071001: 'Check DESCOPE_PROJECT_ID and the API region in DESCOPE_BASE_URL.',
  E061001: 'Enable OTP for the selected delivery method in the Descope project.',
  E061002: 'Check the self-registration policy for the Descope signup-in operation.',
  E032106: 'Check the recipient mobile number and country code.',
  E032101: 'Check the SMS connector, allowed destinations and sending limits in Descope.',
  E125004: 'Inspect the messaging connector in the Descope audit log.',
  E130429: 'Wait for the Descope request limit to reset.'
};
const networkCodes = new Set(['ENOTFOUND', 'EAI_AGAIN', 'ECONNREFUSED', 'ECONNRESET', 'ETIMEDOUT',
  'UND_ERR_CONNECT_TIMEOUT', 'CERT_HAS_EXPIRED', 'UNABLE_TO_VERIFY_LEAF_SIGNATURE']);

// Only these locally constructed messages are safe to write to the operator log.
export class DescopeError extends Error {}
export class GoogleOAuthError extends Error {}

export function providers(config, request = fetch, createMailTransport) {
  const whatsapp = messageCentral(config, request);
  const gmail = gmailOtp(config, createMailTransport);
  const descopeBase = new URL(config.DESCOPE_BASE_URL || 'https://api.descope.com');
  if (descopeBase.protocol !== 'https:') throw Error('Descope requires an HTTPS API host.');
  async function descope(action, method, destination, code) {
    const headers = { Authorization: 'Bearer ' + config.DESCOPE_PROJECT_ID, 'Content-Type': 'application/json' };
    let resp;
    try {
      resp = await request(new URL('/v1/auth/otp/' + action + '/' + method, descopeBase), {
        method: 'POST', headers, body: JSON.stringify({ loginId: destination, code }),
        signal: AbortSignal.timeout(12000), redirect: 'error'
      });
    } catch (error) {
      const cause = error?.cause?.code || error?.code;
      const reason = networkCodes.has(cause) ? cause : error?.name === 'TimeoutError' ? 'timeout' : 'connection failed';
      throw new DescopeError('Descope ' + reason + '. Check DESCOPE_BASE_URL and outbound HTTPS connectivity.');
    }
    if (action === 'verify' && [400,401,403,404].includes(resp.status)) return null;
    if (!resp.ok) {
      const failure = await resp.json().catch(() => null);
      const code = typeof failure?.errorCode === 'string' && /^E\d{6}$/.test(failure.errorCode) ? failure.errorCode : '';
      const hint = descopeHints[code] || 'Check the project delivery settings and Descope audit log.';
      throw new DescopeError('Descope HTTP ' + resp.status + (code ? ' (' + code + ')' : '') + '. ' + hint);
    }
    if (action === 'verify') return resp.json();
    await resp.body?.cancel().catch(() => {});
  }
  return {
    configured(method) {
      if (method === 'email' && gmail) return gmail.configured;
      return Boolean(method === 'whatsapp'
        ? config.MC_API_KEY && config.MC_PROJECT_ID && config.MC_TEMPLATE_ID
        : config.DESCOPE_PROJECT_ID);
    },
    usesLocalCode(method) {
      return method === 'whatsapp' || (method === 'email' && Boolean(gmail?.configured));
    },
    async send(method, to, code, purpose) {
      if (method === 'email' && gmail) return gmail.send(to, code, purpose);
      if (method === 'whatsapp') return whatsapp(to.slice(3), code);
      await descope('signup-in', method, to);
    },
    async verify(method, to, code) {
      const result = await descope('verify', method, to, code);
      const user = result?.user;
      if (!result?.sessionJwt || !user) return false;
      return method === 'sms' ? user.verifiedPhone === true && user.phone === to
        : user.verifiedEmail === true && user.email?.toLowerCase() === to;
    },
    async googleProfile(code, verifier, redirectUri) {
      let response;
      try {
        response = await request('https://oauth2.googleapis.com/token', {
          method: 'POST', body: new URLSearchParams({ client_id: config.GOOGLE_CLIENT_ID,
            client_secret: config.GOOGLE_CLIENT_SECRET, grant_type: 'authorization_code',
            code, code_verifier: verifier, redirect_uri: redirectUri }),
          redirect: 'error', signal: AbortSignal.timeout(12000)
        });
      } catch {
        throw new GoogleOAuthError('Google token service could not be reached. Please try again.');
      }
      if (!response.ok) {
        const result = await response.json().catch(() => ({}));
        const reason = ['invalid_client', 'invalid_grant', 'redirect_uri_mismatch'].includes(result?.error)
          ? result.error : 'unknown';
        console.error('Google token exchange failed. HTTP ' + response.status + ' (' + reason + ').');
        if (reason === 'invalid_client') {
          throw new GoogleOAuthError('Google sign-in credentials need updating. Check the OAuth client ID and secret.');
        }
        if (reason === 'redirect_uri_mismatch') {
          throw new GoogleOAuthError('Google sign-in redirect URL needs updating in Google Cloud.');
        }
        throw new GoogleOAuthError('Google sign-in expired or could not be completed. Please try again.');
      }
      const { access_token: accessToken } = await response.json();
      if (typeof accessToken !== 'string' || !accessToken) {
        throw new GoogleOAuthError('Google access was not granted. Please try again.');
      }
      let info;
      try {
        info = await request('https://openidconnect.googleapis.com/v1/userinfo', {
          headers: { Authorization: 'Bearer ' + accessToken }, redirect: 'error', signal: AbortSignal.timeout(12000)
        });
      } catch {
        throw new GoogleOAuthError('Google profile service could not be reached. Please try again.');
      }
      if (!info.ok) {
        console.error('Google profile lookup failed. HTTP ' + info.status + '.');
        throw new GoogleOAuthError('Google profile is unavailable. Please try again.');
      }
      const profile = await info.json();
      requireThat(typeof profile.sub === 'string' && profile.sub && profile.email_verified === true,
        400, 'Choose a Google account with a verified email.');
      return profile;
    }
  };
}
