const assert = require('node:assert/strict');
const { test } = require('node:test');
const { audit } = require('../dist/auditor');
const { analyzeHeaders } = require('../dist/auditor/headers');
const { gradeAudit, letterGrade } = require('../dist/auditor/grade');
const { describeTls } = require('../dist/auditor/tls');
const { isPublicAddress, normalizeTarget, resolvePublic } = require('../dist/auditor/target');
const { deps, tls, strongHeaders } = require('./fixture.cjs');

test('cabeçalhos fortes e frame-ancestors ganham a pontuação máxima', () => {
  const findings = analyzeHeaders(strongHeaders, true);
  assert.equal(findings.length, 9);
  assert.equal(findings.reduce((sum, item) => sum + item.earned, 0), 75);
  assert.ok(findings.every((item) => item.status === 'ok'));
});

test('cabeçalhos ausentes, fracos, inválidos e informativos', () => {
  assert.ok(analyzeHeaders({}, true).every((item) => item.status === 'missing'));
  const findings = analyzeHeaders({
    'content-security-policy': "default-src 'self'; script-src * 'unsafe-inline' 'unsafe-eval'; frame-ancestors *",
    'x-frame-options': 'DENY',
    'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
    'referrer-policy': 'no-referrer, unsafe-url',
    'permissions-policy': 'camera=()',
    'x-content-type-options': 'bad',
    server: 'Servidor de teste'
  }, false);
  const item = (name) => findings.find((header) => header.name === name);
  assert.equal(item('Content-Security-Policy').status, 'warning');
  assert.equal(item('X-Frame-Options').status, 'weak');
  assert.equal(item('Strict-Transport-Security').earned, 0);
  assert.equal(item('Referrer-Policy').status, 'weak');
  assert.equal(item('Permissions-Policy').earned, 2);
  assert.equal(item('X-Content-Type-Options').status, 'weak');
  assert.equal(item('Server').status, 'warning');
  assert.equal(analyzeHeaders({ 'strict-transport-security': 'max-age="31536000; includeSubDomains; preload' }, true)[1].earned, 0);
});

test('TLS extrai emissor, CN, SAN, datas e dias completos, inclusive expirados', () => {
  const evaluated = describeTls({
    issuer: { CN: 'CA de teste' }, subject: { CN: 'example.com' }, subjectaltname: 'DNS:example.com',
    valid_from: 'Jan 01 2025 00:00:00 GMT', valid_to: 'Feb 01 2025 00:00:00 GMT'
  }, 'TLSv1.1', 'TLS_TEST', false, 'CERT_HAS_EXPIRED', Date.UTC(2025, 1, 2));
  assert.deepEqual(evaluated, {
    protocol: 'TLSv1.1', cipher: 'TLS_TEST', issuer: 'CN=CA de teste', subjectCN: 'example.com',
    sans: 'DNS:example.com', validFrom: '2025-01-01T00:00:00.000Z', validTo: '2025-02-01T00:00:00.000Z',
    daysRemaining: -1, authorized: false, authorizationError: 'CERT_HAS_EXPIRED'
  });
  assert.equal(describeTls({}, null, null, false, null).daysRemaining, null);
  const grade = gradeAudit(analyzeHeaders(strongHeaders, true), evaluated, true, true);
  assert.equal(grade.score, 59);
  assert.ok(grade.tips.some((tip) => tip.title === 'Use TLS moderno'));
});

test('nota cobre limites A+ a F e penaliza certificado inválido ou TLS antigo', () => {
  for (const [score, letter] of [[100, 'A+'], [95, 'A+'], [94, 'A'], [85, 'A'], [84, 'B'], [75, 'B'],
    [74, 'C'], [60, 'C'], [59, 'D'], [45, 'D'], [44, 'E'], [30, 'E'], [29, 'F'], [0, 'F']]) {
    assert.equal(letterGrade(score), letter);
  }
  const headers = analyzeHeaders(strongHeaders, true);
  assert.equal(gradeAudit(headers, tls, true, true).score, 100);
  assert.equal(gradeAudit(headers, { ...tls, protocol: 'TLSv1.1' }, true, true).score, 74);
  assert.equal(gradeAudit([], null, false, false).grade, 'F');
  assert.ok(gradeAudit(headers, { ...tls, daysRemaining: 6 }, true, true).tips.some((tip) => tip.title === 'Renove o certificado TLS'));
});

test('normalização bloqueia IPs não públicos, credenciais e portas não padrão', () => {
  for (const ip of ['0.0.0.0', '127.0.0.1', '10.1.2.3', '172.16.10.5', '192.168.3.4', '169.254.1.2', '100.64.0.5',
    '224.1.2.3', '::', '::1', '::ffff:127.0.0.1', 'fc00::1', 'fe80::1', 'ff00::1', '2002:7f00:1::']) {
    assert.equal(isPublicAddress(ip), false, ip);
  }
  for (const value of ['', 'https://localhost', 'http://2130706433', 'http://0x7f.0.0.1', 'http://[::1]',
    'https://example.com:8123', 'ftp://example.com', 'https://user:pass@example.com']) {
    assert.throws(() => normalizeTarget(value), { code: 'TARGET' }, value);
  }
  assert.equal(isPublicAddress('1.1.1.1'), true);
  assert.equal(isPublicAddress('2606:4700:4700::1111'), true);
  assert.equal(normalizeTarget(' EXEMPLO.com/path#hash ').href, 'http://exemplo.com/path');
  assert.equal(normalizeTarget('https://exémplo.com').hostname, 'xn--exmplo-cva.com');
});

test('DNS rejeita resposta que mistura endereços públicos e privados', async () => {
  const url = normalizeTarget('example.com');
  const signal = AbortSignal.timeout(1000);
  const v4 = { address: '93.184.215.14', family: 4 };
  await assert.rejects(resolvePublic(url, signal, async () => [v4, { address: '::1', family: 6 }]), { code: 'TARGET' });
  await assert.rejects(resolvePublic(url, signal, async () => []), { code: 'TARGET' });
  assert.deepEqual(await resolvePublic(url, signal, async () => [v4]), v4);
});

test('auditoria segue o upgrade HTTP, fixa cada IP validado e pontua o destino final', async () => {
  const calls = [];
  const report = await audit('http://example.com', 1000, {
    ...deps,
    request: async (...args) => {
      calls.push([args[0].href, args[1]]);
      return deps.request(...args);
    }
  });
  assert.deepEqual(calls, [['http://example.com/', '93.184.215.14'], ['https://example.com/', '93.184.215.14']]);
  assert.equal(report.upgraded, true);
  assert.equal(report.redirects.length, 1);
  assert.equal(report.httpStatus, 200);
  assert.equal(report.grade, 'A+');
});

test('auditoria bloqueia redirecionamento privado antes de conectar', async () => {
  let requests = 0;
  await assert.rejects(audit('http://example.com', 1000, {
    ...deps,
    request: async () => {
      requests++;
      return { status: 302, headers: { location: 'http://127.0.0.1/' } };
    }
  }), { code: 'TARGET' });
  assert.equal(requests, 1);
});

test('auditoria limita redirecionamentos e aplica prazo global', async () => {
  let requests = 0;
  await assert.rejects(audit('http://example.com', 1000, {
    ...deps,
    request: async () => ({ status: 301, headers: { location: '/r/' + ++requests } })
  }), { code: 'NETWORK' });
  assert.equal(requests, 6);
  await assert.rejects(audit('example.com', 5, {
    ...deps,
    request: (_url, _address, signal) => new Promise((_resolve, reject) => {
      const keepAlive = setTimeout(() => reject(new Error('fixture')), 1000);
      signal.addEventListener('abort', () => { clearTimeout(keepAlive); reject(signal.reason); }, { once: true });
    })
  }), { code: 'TIMEOUT' });
});

test('certificado não autorizado rende diagnóstico, mas não cabeçalhos sem validação', async () => {
  const report = await audit('https://example.com', 1000, {
    ...deps,
    request: async () => { throw new Error('cert'); },
    tls: async () => ({ ...tls, authorized: false, authorizationError: 'CERT_HAS_EXPIRED' })
  });
  assert.equal(report.httpStatus, null);
  assert.deepEqual(report.headers, []);
  assert.equal(report.tls.authorizationError, 'CERT_HAS_EXPIRED');
  assert.ok(report.httpError);
});

test('domínio sem HTTPS pode ser auditado por HTTP, sem degradar uma URL HTTPS explícita', async () => {
  const onlyHttp = {
    ...deps,
    request: async (url) => {
      if (url.protocol === 'https:') throw new Error('unavailable');
      return { status: 200, headers: {} };
    },
    tls: async () => { throw new Error('unavailable'); }
  };
  const report = await audit('example.com', 1000, onlyHttp);
  assert.equal(report.secure, false);
  assert.equal(report.httpStatus, 200);
  assert.equal(report.tls, null);
  await assert.rejects(audit('https://example.com', 1000, onlyHttp), { code: 'NETWORK' });
});
