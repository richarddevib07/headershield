const auditor = require('../dist/auditor');
const { describeTls } = require('../dist/auditor/tls');

const strongHeaders = {
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
  'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin',
  'cross-origin-embedder-policy': 'require-corp'
};

const tls = describeTls({
  issuer: { CN: 'CA de teste' }, subject: { CN: 'example.com' }, subjectaltname: 'DNS:example.com',
  valid_from: 'Jan 01 2025 00:00:00 GMT', valid_to: 'Jan 01 2099 00:00:00 GMT'
}, 'TLSv1.3', 'TLS_AES_256_GCM_SHA384', true, null);

const deps = {
  resolve: async () => ({ address: '93.184.215.14', family: 4 }),
  request: async (url) => url.protocol === 'http:'
    ? { status: 301, headers: { location: 'https://example.com' } }
    : { status: 200, headers: strongHeaders },
  tls: async () => tls
};

if (process.env.HEADERSHIELD_TEST_CLI === '1') {
  const realAudit = auditor.audit;
  auditor.audit = (input, timeout) => realAudit(input, timeout, deps);
}

module.exports = { strongHeaders, tls, deps };
