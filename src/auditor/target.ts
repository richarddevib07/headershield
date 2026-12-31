import { lookup } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';

export class AuditError extends Error {
  constructor(readonly code: 'TARGET' | 'NETWORK' | 'TIMEOUT', message: string) {
    super(message);
  }
}

const excluded = new BlockList();
for (const [address, prefix] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
  ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]
] as const) excluded.addSubnet(address, prefix);
for (const [address, prefix] of [
  ['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20]
] as const) excluded.addSubnet(address, prefix, 'ipv6');

const globalIPv6 = new BlockList();
globalIPv6.addSubnet('2000::', 3, 'ipv6');

export function isPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 4) return !excluded.check(address, 'ipv4');
  if (family === 6 && !address.includes('%')) {
    return globalIPv6.check(address, 'ipv6') && !excluded.check(address, 'ipv6');
  }
  return false;
}

export function hostname(url: URL): string {
  return url.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

function blocked(): AuditError {
  return new AuditError('TARGET', 'Somente destinos com endereços IP públicos são permitidos.');
}

export function validateTarget(url: URL): URL {
  const host = hostname(url);
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.port) {
    throw new AuditError('TARGET', 'Use HTTP ou HTTPS, sem credenciais e com a porta padrão.');
  }
  if (isIP(host)) {
    if (!isPublicAddress(host)) throw blocked();
  } else if (!/^(?=.{1,253}$)(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/i.test(host)
    || /\.(localhost|local|internal|test|invalid|onion|home\.arpa)$/i.test(host)) {
    throw new AuditError('TARGET', 'Informe um domínio público válido.');
  }
  url.hash = '';
  return url;
}

export function normalizeTarget(input: string): URL {
  const value = input.trim();
  if (!value || value.length > 2048 || /[\s\\\x00-\x1f\x7f]/u.test(value) || value.startsWith('/')) {
    throw new AuditError('TARGET', 'Informe um domínio ou uma URL HTTP(S) válida.');
  }
  let url: URL;
  try {
    url = new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(value) ? value : `http://${value}`);
  } catch {
    throw new AuditError('TARGET', 'Informe um domínio ou uma URL HTTP(S) válida.');
  }
  return validateTarget(url);
}

export function abortable<T>(operation: Promise<T>, signal: AbortSignal): Promise<T> {
  return new Promise((resolve, reject) => {
    const abort = () => reject(signal.reason);
    operation.then(resolve, reject).finally(() => signal.removeEventListener('abort', abort));
    signal.addEventListener('abort', abort, { once: true });
    if (signal.aborted) abort();
  });
}

export async function resolvePublic(url: URL, signal: AbortSignal, resolve = lookup) {
  const host = hostname(validateTarget(url));
  const family = isIP(host);
  if (family) return { address: host, family };
  const addresses = await abortable(resolve(host, { all: true, verbatim: true }), signal);
  const first = addresses[0];
  if (!first || !addresses.every(({ address, family }) => family === isIP(address) && isPublicAddress(address))) {
    throw blocked();
  }
  return addresses.find(({ family }) => family === 4) ?? first;
}
