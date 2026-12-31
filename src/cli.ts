#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { audit, DEFAULT_TIMEOUT, type AuditReport } from './auditor';
import { AuditError } from './auditor/target';

const version: string = require('../package.json').version;
const help = `HeaderShield — auditoria HTTP e TLS

Uso: headershield <domínio ou URL> [opções]

  --json          Exporta o relatório em JSON
  --timeout <ms>  Prazo total, de 100 a 30000 ms (padrão: ${DEFAULT_TIMEOUT})
  --no-color      Desativa cores no terminal
  --help          Exibe esta ajuda
  --version       Exibe a versão

Exemplo: headershield github.com --json`;

const labels = { ok: 'OK', warning: 'Atenção', weak: 'Fraco', missing: 'Ausente' };

export function printReport(report: AuditReport, color: boolean): string {
  const paint = (value: string, code: number) => color ? `\x1b[${code}m${value}\x1b[0m` : value;
  const tls = report.tls;
  const issuer = tls?.issuer?.replace(/[\x00-\x1f\x7f-\x9f]/g, '') || '—';
  const rows = report.headers.map((header) =>
    `  ${header.name.padEnd(32)} ${paint(labels[header.status].padEnd(8), header.status === 'ok' ? 32 : 33)} ${header.detail}`);
  return [
    paint(`HeaderShield | Nota ${report.grade} · ${report.score}/100`, report.score >= 75 ? 32 : 33),
    `Destino: ${report.finalUrl} | HTTP ${report.httpStatus ?? 'indisponível'}`,
    `Redirecionamento HTTP → HTTPS: ${report.upgraded ? 'detectado' : 'não detectado'}`,
    `TLS: ${tls?.protocol ?? 'indisponível'} · ${tls?.cipher ?? 'cifra desconhecida'}`,
    tls ? `Certificado: ${tls.authorized ? 'válido' : 'não autorizado'} · Emissor: ${issuer} · Validade: ${tls.validTo ?? '—'} (${tls.daysRemaining ?? '—'} dias)` : report.tlsError,
    tls?.authorizationError ? `Erro de validação: ${tls.authorizationError}` : null,
    report.httpError,
    '\nCabeçalhos',
    ...(rows.length ? rows : ['  Nenhum cabeçalho disponível para análise.']),
    '\nRecomendações',
    ...(report.tips.length ? report.tips.map((tip) => `  • ${tip.title}: ${tip.detail}${tip.snippet ? `\n    ${tip.snippet}` : ''}`) : ['  Nenhuma recomendação.'])
  ].filter((line) => line != null).join('\n');
}

async function main() {
  let domain: string;
  let timeout: number;
  let json: boolean;
  let noColor: boolean;
  try {
    const { values, positionals } = parseArgs({
      allowPositionals: true,
      options: {
        help: { type: 'boolean' }, version: { type: 'boolean' }, json: { type: 'boolean' },
        'no-color': { type: 'boolean' }, timeout: { type: 'string' }
      }
    });
    if (values.help) { console.log(help); return; }
    if (values.version) { console.log(version); return; }
    if (positionals.length !== 1 || !positionals[0]) throw new Error();
    const limit = values.timeout ?? String(DEFAULT_TIMEOUT);
    timeout = Number(limit);
    if (!/^\d+$/.test(limit) || timeout < 100 || timeout > 30000) throw new Error();
    domain = positionals[0];
    json = values.json ?? false;
    noColor = values['no-color'] ?? false;
  } catch {
    console.error('Argumentos inválidos. Use headershield --help.');
    process.exitCode = 2;
    return;
  }
  try {
    const report = await audit(domain, timeout);
    console.log(json ? JSON.stringify(report, null, 2) : printReport(report, process.stdout.isTTY && !noColor && !('NO_COLOR' in process.env)));
  } catch (error) {
    const message = error instanceof AuditError ? error.message : 'Falha inesperada durante a auditoria.';
    console.error(json ? JSON.stringify({ error: message }) : `Erro: ${message}`);
    process.exitCode = 1;
  }
}

if (require.main === module) void main();
