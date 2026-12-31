import { isIP } from 'node:net';
import { connect, type PeerCertificate, type TLSSocket } from 'node:tls';

export interface TlsDetails {
  protocol: string | null;
  cipher: string | null;
  issuer: string | null;
  subjectCN: string | null;
  sans: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysRemaining: number | null;
  authorized: boolean;
  authorizationError: string | null;
}

function date(value: string | undefined): number | null {
  const timestamp = Date.parse(value ?? '');
  return Number.isFinite(timestamp) ? timestamp : null;
}

export function describeTls(
  certificate: Partial<PeerCertificate>, protocol: string | null, cipher: string | null,
  authorized: boolean, authorizationError: string | null, now = Date.now()
): TlsDetails {
  const start = date(certificate.valid_from);
  const end = date(certificate.valid_to);
  const issuer = Object.entries(certificate.issuer ?? {}).map(([key, value]) => `${key}=${value}`).join(', ');
  const cn = certificate.subject?.CN;
  return {
    protocol, cipher, issuer: issuer || null, subjectCN: typeof cn === 'string' ? cn : null,
    sans: certificate.subjectaltname ?? null,
    validFrom: start === null ? null : new Date(start).toISOString(),
    validTo: end === null ? null : new Date(end).toISOString(),
    daysRemaining: end === null ? null : Math.floor((end - now) / 86400000),
    authorized, authorizationError
  };
}

export function inspectTls(host: string, address: string, signal: AbortSignal): Promise<TlsDetails> {
  return new Promise((resolve, reject) => {
    let socket: TLSSocket;
    const abort = () => socket.destroy(signal.reason);
    signal.throwIfAborted();
    socket = connect({
      host: address, port: 443, servername: isIP(host) ? undefined : host,
      rejectUnauthorized: false
    });
    socket.once('error', reject);
    socket.once('close', () => signal.removeEventListener('abort', abort));
    signal.addEventListener('abort', abort, { once: true });
    socket.once('secureConnect', () => {
      resolve(describeTls(socket.getPeerCertificate(), socket.getProtocol(),
        socket.getCipher()?.standardName ?? null,
        socket.authorized, socket.authorizationError ? String(socket.authorizationError) : null));
      socket.destroy();
    });
  });
}
