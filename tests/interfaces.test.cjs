const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const { once } = require('node:events');
const { join } = require('node:path');
const { test } = require('node:test');
const { audit } = require('../dist/auditor');
const { AuditError } = require('../dist/auditor/target');
const { createDashboard } = require('../dist/server');
const { deps } = require('./fixture.cjs');

test('dashboard entrega arquivos locais, health check e cabeçalhos de proteção', async (t) => {
  const server = createDashboard();
  server.listen(0, '127.0.0.1');
  t.after(() => server.close());
  await once(server, 'listening');
  const origin = 'http://127.0.0.1:' + server.address().port;
  const health = await fetch(origin + '/api/health');
  assert.deepEqual(await health.json(), { status: 'ok' });
  const page = await fetch(origin);
  assert.equal(page.status, 200);
  assert.equal(page.headers.get('x-content-type-options'), 'nosniff');
  assert.match(page.headers.get('content-security-policy'), /frame-ancestors 'none'/);
  assert.match(await page.text(), /Nova auditoria/);
  assert.match((await fetch(origin + '/app.js')).headers.get('content-type'), /javascript/);
  assert.equal((await fetch(origin + '/inexistente')).status, 404);
});

test('API aceita GET/POST e trata entradas vazias, destino privado e falhas', async (t) => {
  const server = createDashboard((domain) => {
    if (domain === 'timeout.example.com') throw new AuditError('TIMEOUT', 'Tempo limite.');
    if (domain === 'network.example.com') throw new AuditError('NETWORK', 'Falha de rede.');
    return audit(domain, 1000, deps);
  });
  server.listen(0, '127.0.0.1');
  t.after(() => server.close());
  await once(server, 'listening');
  const url = 'http://127.0.0.1:' + server.address().port + '/api/audit';
  const post = (body, headers = { 'Content-Type': 'application/json' }) => fetch(url, { method: 'POST', headers, body });
  for (const request of [fetch(url + '?domain=example.com'), post('{"domain":"example.com"}')]) {
    const response = await request;
    assert.equal(response.status, 200);
    const data = await response.json();
    assert.equal(data.domain, 'example.com');
    assert.equal(data.grade, 'A+');
  }
  for (const [request, status] of [[fetch(url), 400], [post('{'), 400], [post('null'), 400],
    [post('{}', {}), 415], [post(' '.repeat(8193)), 413],
    [fetch(url + '?domain=127.0.0.1'), 400], [fetch(url, { method: 'PUT' }), 405],
    [fetch(url + '?domain=example.com', { headers: { 'Sec-Fetch-Site': 'cross-site' } }), 403],
    [fetch(url + '?domain=timeout.example.com'), 504], [fetch(url + '?domain=network.example.com'), 502]]) {
    const response = await request;
    assert.equal(response.status, status);
    assert.ok((await response.json()).error);
  }
});

test('CLI --json gera relatório, sem cor, e rejeita domínio vazio e endereço privado', () => {
  const cli = join(__dirname, '../dist/cli.js');
  const json = execFileSync(process.execPath, ['--require', join(__dirname, 'fixture.cjs'), cli, 'example.com', '--json', '--timeout', '1000'], {
    encoding: 'utf8', env: { ...process.env, HEADERSHIELD_TEST_CLI: '1' }
  });
  assert.equal(JSON.parse(json).grade, 'A+');
  assert.doesNotMatch(json, /\x1b\[/);
  assert.match(execFileSync(process.execPath, [cli, '--help'], { encoding: 'utf8' }), /--no-color/);
  assert.equal(execFileSync(process.execPath, [cli, '--version'], { encoding: 'utf8' }).trim(), '1.0.0');
  assert.equal(spawnSync(process.execPath, [cli, '--json']).status, 2);
  const failure = spawnSync(process.execPath, [cli, '127.0.0.1', '--json'], { encoding: 'utf8' });
  assert.equal(failure.status, 1);
  assert.match(JSON.parse(failure.stderr).error, /públicos/);
});
