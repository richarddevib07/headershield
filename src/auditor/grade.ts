import type { Finding } from './headers';
import type { TlsDetails } from './tls';

export function letterGrade(score: number): 'A+' | 'A' | 'B' | 'C' | 'D' | 'E' | 'F' {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 45) return 'D';
  if (score >= 30) return 'E';
  return 'F';
}

export function gradeAudit(headers: Finding[], tls: TlsDetails | null, secure: boolean, upgraded: boolean) {
  const modern = ['TLSv1.2', 'TLSv1.3'].includes(tls?.protocol ?? '');
  const certificateValid = tls?.authorized === true && tls.daysRemaining !== null && tls.daysRemaining >= 0;
  const tips: { title: string; detail: string; snippet?: string }[] = [];
  if (!secure || !upgraded) tips.push({
    title: 'Redirecione HTTP para HTTPS',
    detail: 'Transfira o tráfego para HTTPS com um redirecionamento permanente e não volte para HTTP.'
  });
  if (!certificateValid) tips.push({
    title: 'Verifique o certificado TLS',
    detail: 'Instale um certificado emitido por uma autoridade confiável, com cadeia completa e nomes compatíveis com o domínio.'
  });
  if (certificateValid && (tls?.daysRemaining ?? 0) < 30) tips.push({
    title: 'Renove o certificado TLS',
    detail: 'Restam menos de 30 dias completos. Renove o certificado e verifique a renovação automática.'
  });
  if (!modern) tips.push({
    title: 'Use TLS moderno',
    detail: 'Configure TLS 1.2 ou 1.3; o auditor mede a versão negociada, não todas as versões aceitas pelo servidor.'
  });
  for (const header of headers) {
    if (header.fix) tips.push({ title: header.name, detail: header.detail, snippet: header.fix });
  }
  const raw = headers.reduce((sum, item) => sum + item.earned, 0)
    + (secure ? 4 : 0) + (upgraded ? 3 : 0) + (certificateValid ? 10 : 0) + (modern ? 8 : 0);
  const score = Math.min(raw, !secure || !certificateValid ? 59 : modern ? 100 : 74);
  return { score, grade: letterGrade(score), tips };
}
