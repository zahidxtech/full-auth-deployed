const base = 'https://whatsapp.messagecentral.com/whatsapp/api/v1/broadcasts';

export function messageCentral(config, request = fetch) {
  let parameterFields;
  async function call(path, body) {
    const headers = { 'x-api-key': config.MC_API_KEY, 'X-Project-Id': config.MC_PROJECT_ID };
    const response = await request(base + path, {
      method: body ? 'POST' : 'GET', headers, body,
      redirect: 'error', signal: AbortSignal.timeout(12000),
    }).catch(() => { throw new Error('Message Central connection failed'); });
    const result = await response.json().catch(() => ({}));
    if (!response.ok || Number(result.responseCode) !== 2000) {
      const code = Number(result.responseCode);
      throw new Error('Message Central HTTP ' + response.status + (Number.isInteger(code) ? ' / API ' + code : ''));
    }
    return result.data;
  }

  async function getParameterFields() {
    const result = await call('/templates/' + config.MC_TEMPLATE_ID + '/parameter-definitions');
    const fields = Array.isArray(result?.headers) ? result.headers : [];
    if (!fields.includes('body_1')) {
      throw new Error('The template parameter definitions did not include body_1');
    }
    return [...new Set(fields.filter(field => typeof field === 'string' &&
      !['template_id','country_code','phone_number'].includes(field)))];
  }

  return async (phone, code) => {
    parameterFields ??= getParameterFields().catch(error => {
      parameterFields = undefined;
      throw error;
    });
    const body = new FormData();
    body.set('template_id', config.MC_TEMPLATE_ID);
    body.set('country_code', '91');
    body.set('phone_number', phone);
    for (const field of await parameterFields) body.set(field, code);
    const result = await call('/single', body);
    if (!result?.messageId) throw new Error('Message Central did not return a message ID');
  };
}
