import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { join } from 'node:path';
import { audit } from './auditor';
import { AuditError } from './auditor/target';

const publicDir = join(__dirname, '..', 'public');
const assets = new Map(([
  ['/', ['index.html', 'text/html; charset=utf-8']],
  ['/app.js', ['app.js', 'text/javascript; charset=utf-8']],
  ['/styles.css', ['styles.css', 'text/css; charset=utf-8']],
  ['/icon.svg', ['icon.svg', 'image/svg+xml']]
] as const).map(([route, [file, type]]) => [route as string, { body: readFileSync(join(publicDir, file)), type }] as const));

function respond(res: ServerResponse, status: number, payload: unknown) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(payload));
}

async function readDomain(req: IncomingMessage): Promise<unknown> {
  const maxBytes = 8192;
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size <= maxBytes) chunks.push(chunk);
      else reject(new Error('payload'));
    });
    req.on('error', reject);
    req.on('end', () => {
      if (size > maxBytes) return;
      try {
        const value: unknown = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        resolve(value !== null && typeof value === 'object' && 'domain' in value ? value.domain : undefined);
      } catch (error) {
        reject(error);
      }
    });
  });
}

export function createDashboard(runAudit: typeof audit = audit) {
  let active = 0;
  return createServer({ requestTimeout: 15000, headersTimeout: 8000 }, async (req, res) => {
    for (const [name, value] of Object.entries({
      'Content-Security-Policy': "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'",
      'Strict-Transport-Security': 'max-age=31536000',
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Cross-Origin-Embedder-Policy': 'require-corp',
      'Cache-Control': 'no-store'
    })) res.setHeader(name, value);

    let url: URL;
    try {
      url = new URL(req.url ?? '/', 'http://localhost');
    } catch {
      return respond(res, 400, { error: 'URL inválida.' });
    }
    const path = url.pathname;
    const isGet = req.method === 'GET';
    if (isGet && path === '/api/health') return respond(res, 200, { status: 'ok' });
    if (path === '/api/audit') {
      if (!isGet && req.method !== 'POST') {
        res.setHeader('Allow', 'GET, POST');
        return respond(res, 405, { error: 'Método não permitido.' });
      }
      if (req.headers['sec-fetch-site'] === 'cross-site') {
        return respond(res, 403, { error: 'Solicitação de outra origem não permitida.' });
      }
      if (active >= 8) return respond(res, 429, { error: 'Muitas auditorias em andamento. Tente novamente em instantes.' });
      active++;
      try {
        let domain: unknown = url.searchParams.get('domain');
        if (!isGet) {
          if (req.headers['content-type']?.split(';')[0]?.trim().toLowerCase() !== 'application/json') {
            return respond(res, 415, { error: 'Envie Content-Type: application/json.' });
          }
          if (Number(req.headers['content-length']) > 8192) {
            return respond(res, 413, { error: 'Corpo da solicitação muito grande.' });
          }
          try {
            domain = await readDomain(req);
          } catch (error) {
            return error instanceof Error && error.message === 'payload'
              ? respond(res, 413, { error: 'Corpo da solicitação muito grande.' })
              : respond(res, 400, { error: 'Envie um objeto JSON válido com o campo domain.' });
          }
        }
        if (typeof domain !== 'string' || !domain.trim()) return respond(res, 400, { error: 'Informe um domínio.' });
        return respond(res, 200, await runAudit(domain));
      } catch (error) {
        if (error instanceof AuditError) {
          return respond(res, { TARGET: 400, TIMEOUT: 504, NETWORK: 502 }[error.code], { error: error.message });
        }
        return respond(res, 500, { error: 'Falha inesperada durante a auditoria.' });
      } finally {
        active--;
      }
    }

    const asset = assets.get(path);
    if (asset && (isGet || req.method === 'HEAD')) {
      res.writeHead(200, { 'Content-Type': asset.type, 'Content-Length': asset.body.length });
      return res.end(isGet ? asset.body : undefined);
    }
    return respond(res, 404, { error: 'Página não encontrada.' });
  });
}

if (require.main === module) {
  const port = Number(process.env.PORT || 3000);
  createDashboard().listen(port, '0.0.0.0', () => console.log(`HeaderShield disponível na porta ${port}`));
}
