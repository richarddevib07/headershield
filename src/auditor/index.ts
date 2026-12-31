import { request as httpRequest, type IncomingHttpHeaders } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { isIP } from 'node:net';
import { analyzeHeaders } from './headers';
import { gradeAudit } from './grade';
import { AuditError, hostname, normalizeTarget, resolvePublic, validateTarget } from './target';
import { inspectTls, type TlsDetails } from './tls';

const REDIRECTS = new Set([301, 302, 303, 307, 308]);
const MAX_REDIRECTS = 5;
export const DEFAULT_TIMEOUT = 10000;

interface ResponseHead {
  status: number;
  headers: IncomingHttpHeaders;
}

export interface AuditDependencies {
  resolve: typeof resolvePublic;
  request: typeof requestHead;
  tls: typeof inspectTls;
}

function requestHead(url: URL, address: string, signal: AbortSignal): Promise<ResponseHead> {
  return new Promise((resolve, reject) => {
    const secure = url.protocol === 'https:';
    const host = hostname(url);
    const request = secure ? httpsRequest : httpRequest;
    const outgoing = request({
      hostname: address,
      port: secure ? 443 : 80,
      servername: secure && !isIP(host) ? host : undefined,
      path: url.pathname + url.search,
      method: 'GET',
      headers: { Host: url.host, 'User-Agent': 'HeaderShield/1.0', Accept: '*/*' },
      agent: false,
      signal,
      maxHeaderSize: 16384
    }, (response) => {
      resolve({ status: response.statusCode ?? 0, headers: response.headers });
      response.destroy();
    });
    outgoing.once('error', reject);
    outgoing.end();
  });
}

function redirect(location: string, url: URL): URL {
  if (location.length > 2048) throw new AuditError('TARGET', 'O redirecionamento retornou uma URL inválida.');
  let next: URL;
  try {
    next = new URL(location, url);
  } catch {
    throw new AuditError('NETWORK', 'O servidor retornou um redirecionamento inválido.');
  }
  return validateTarget(next);
}

function httpsVersion(url: URL): URL {
  const secure = new URL(url);
  secure.protocol = 'https:';
  return secure;
}

export async function audit(input: string, timeout = DEFAULT_TIMEOUT, deps: AuditDependencies = {
  resolve: resolvePublic, request: requestHead, tls: inspectTls
}) {
  const original = normalizeTarget(input);
  const explicitHttp = /^http:\/\//i.test(input.trim());
  const bare = !/^https?:\/\//i.test(input.trim());
  let url = explicitHttp ? original : httpsVersion(original);
  const signal = AbortSignal.timeout(timeout);
  const redirects: { from: string; to: string; status: number }[] = [];
  let response: ResponseHead | undefined;
  let tls: TlsDetails | null = null;
  let tlsError: string | null = null;
  let httpError: string | null = null;
  let upgraded = false;
  let address = '';
  try {
    for (;;) {
      ({ address } = await deps.resolve(url, signal));
      try {
        response = await deps.request(url, address, signal);
      } catch (error) {
        signal.throwIfAborted();
        if (url.protocol !== 'https:') throw error;
        try {
          tls = await deps.tls(hostname(url), address, signal);
        } catch (tlsFailure) {
          signal.throwIfAborted();
          if (!bare || redirects.length || original.pathname !== '/' || original.search) throw tlsFailure;
          url = original;
          continue;
        }
        if (tls.authorized) throw error;
        httpError = 'Os cabeçalhos não foram coletados porque a conexão HTTPS não pôde ser validada.';
        response = undefined;
        break;
      }
      const location = response.headers.location;
      if (!REDIRECTS.has(response.status) || !location) break;
      if (redirects.length >= MAX_REDIRECTS) {
        throw new AuditError('NETWORK', 'Limite de cinco redirecionamentos excedido.');
      }
      const next = redirect(location, url);
      if (url.protocol === 'http:' && next.protocol === 'https:') upgraded = true;
      redirects.push({ from: url.href, to: next.href, status: response.status });
      url = next;
    }
  } catch (error) {
    if (error instanceof AuditError) throw error;
    if (signal.aborted) throw new AuditError('TIMEOUT', 'O destino não respondeu dentro do tempo limite.');
    throw new AuditError('NETWORK', 'Não foi possível acessar o destino. Verifique o domínio e a conexão.');
  }
  const secure = url.protocol === 'https:';
  const probeSignal = AbortSignal.any([signal, AbortSignal.timeout(1800)]);
  const checkUpgrade = async () => {
    if (explicitHttp || upgraded || url.protocol !== 'https:') return;
    try {
      const probe = new URL('/', original);
      probe.protocol = 'http:';
      const { address: probeAddress } = await deps.resolve(probe, probeSignal);
      const head = await deps.request(probe, probeAddress, probeSignal);
      if (REDIRECTS.has(head.status) && head.headers.location) {
        const next = redirect(head.headers.location, probe);
        upgraded = next.protocol === 'https:' && [hostname(original), hostname(url)].includes(hostname(next));
      }
    } catch {
      // A sondagem HTTP é complementar à auditoria principal.
    }
  };
  async function checkTls() {
    if (tls) return;
    try {
      tls = await deps.tls(hostname(url), address, signal);
    } catch {
      tlsError = signal.aborted ? 'Tempo limite ao consultar o TLS.' : 'Não foi possível completar a negociação TLS com o destino.';
    }
  }
  await Promise.all([checkTls(), checkUpgrade()]);
  const headers = response ? analyzeHeaders(response.headers, secure) : [];
  return {
    domain: hostname(original), finalUrl: url.href, httpStatus: response?.status ?? null,
    secure, upgraded: secure && upgraded, redirects, headers, tls, tlsError, httpError,
    ...gradeAudit(headers, tls, secure, secure && upgraded)
  };
}

export type AuditReport = Awaited<ReturnType<typeof audit>>;
