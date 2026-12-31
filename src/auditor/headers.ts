import type { IncomingHttpHeaders } from 'node:http';

export interface Finding {
  name: string;
  status: 'ok' | 'warning' | 'missing' | 'weak';
  value: string | null;
  earned: number;
  weight: number;
  detail: string;
  fix?: string;
}

function finding(name: string, value: string | null, weight: number, earned: number,
  detail: string, fix: string, status?: Finding['status']): Finding {
  const result = status ?? (earned === weight ? 'ok' : !value ? 'missing' : earned ? 'warning' : 'weak');
  return { name, status: result, value, weight, earned, detail, ...(result !== 'ok' && { fix }) };
}

export function analyzeHeaders(headers: IncomingHttpHeaders, secure: boolean): Finding[] {
  const get = (name: string) => {
    const value = headers[name.toLowerCase()];
    return (Array.isArray(value) ? value.join(', ') : value)?.trim() || null;
  };
  const csp = get('Content-Security-Policy');
  const policies = (csp ?? '').split(',').map((policy) => {
    const directives = new Map<string, string[]>();
    for (const part of policy.split(';')) {
      const [name, ...sources] = part.trim().toLowerCase().split(/\s+/);
      if (name && !directives.has(name)) directives.set(name, sources);
    }
    return directives;
  });
  const scriptDirectives = ['script-src-elem', 'script-src-attr', 'script-src'] as const;
  const safeScriptSources = (sources: string[]) => sources.length > 0 && !sources.some(
    (value) => ["'unsafe-inline'", "'unsafe-eval'", "'wasm-unsafe-eval'"].includes(value)
      || value.includes('*') || /^[a-z][a-z\d+.-]*:$/.test(value)
  );
  const strongCsp = scriptDirectives.every((directive) => policies.some((policy) => {
    const sources = policy.get(directive) ?? policy.get('script-src') ?? policy.get('default-src');
    return sources && safeScriptSources(sources);
  }));
  const frameProtected = policies.some((policy) => {
    const sources = policy.get('frame-ancestors');
    return sources?.length === 1 && ["'none'", "'self'"].includes(sources[0] ?? '');
  });

  const hsts = get('Strict-Transport-Security');
  const hstsParts = (hsts ?? '').toLowerCase().split(';').map((s) => s.trim());
  const ages = hstsParts.filter((part) => /^max-age(?:\s*=|$)/.test(part));
  const maxAge = ages.length === 1 ? /^max-age\s*=\s*(?:"(\d+)"|(\d+))$/.exec(ages[0] ?? '') : null;
  const hstsAge = Number(maxAge?.[1] ?? maxAge?.[2] ?? 0);
  const hstsScore = secure && hstsAge > 0
    ? (hstsAge >= 31536000 ? 8 : 3) + (hstsParts.includes('includesubdomains') ? 3 : 0)
      + (hstsAge >= 31536000 && hstsParts.includes('includesubdomains') && hstsParts.includes('preload') ? 1 : 0) : 0;

  const xfo = get('X-Frame-Options');
  const cspGovernsFrames = policies.some((policy) => policy.has('frame-ancestors'));
  const antiFrame = frameProtected || (!cspGovernsFrames && /^(deny|sameorigin)$/i.test(xfo ?? ''));
  const nosniff = get('X-Content-Type-Options');
  const hasNosniff = /^nosniff$/i.test(nosniff ?? '');
  const referrer = get('Referrer-Policy');
  const knownPolicies = new Set([
    'no-referrer', 'no-referrer-when-downgrade', 'same-origin', 'origin', 'strict-origin',
    'origin-when-cross-origin', 'strict-origin-when-cross-origin', 'unsafe-url'
  ]);
  const effectiveReferrer = (referrer ?? '').toLowerCase().split(',').map((s) => s.trim())
    .filter((s) => knownPolicies.has(s)).at(-1);
  const strictReferrer = ['no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin']
    .includes(effectiveReferrer ?? '');
  const permissions = get('Permissions-Policy');
  const restricted = ['camera', 'microphone', 'geolocation'].filter(
    (feature) => new RegExp(`(?:^|,)\\s*${feature}\\s*=\\s*\\(\\s*\\)\\s*(?:,|$)`, 'i').test(permissions ?? '')
  );
  const findings: Finding[] = [
    finding('Content-Security-Policy', csp, 18, strongCsp ? 18 : csp ? 6 : 0,
      strongCsp ? 'As fontes de scripts têm restrições explícitas.' : 'Defina fontes de script restritas; evite curingas, unsafe-inline e unsafe-eval.',
      "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
    finding('Strict-Transport-Security', hsts, 12, hstsScore,
      hstsScore === 12 ? 'HSTS de longo prazo inclui subdomínios e o sinalizador preload.'
        : secure ? 'Use max-age de pelo menos um ano. Só inclua subdomínios/preload após garantir HTTPS em todos eles.'
          : 'HSTS só tem efeito quando servido por HTTPS.',
      'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'),
    finding('X-Frame-Options', xfo, 8, antiFrame ? 8 : 0,
      frameProtected ? 'Proteção fornecida por frame-ancestors na CSP.'
        : antiFrame ? 'A página restringe a incorporação em frames.' : 'Restrinja a incorporação para evitar clickjacking.',
      cspGovernsFrames ? "frame-ancestors 'none';" : 'X-Frame-Options: DENY'),
    finding('X-Content-Type-Options', nosniff, 8, hasNosniff ? 8 : 0,
      hasNosniff ? 'A detecção automática de MIME está bloqueada.' : 'Impeça que o navegador reinterprete o tipo MIME.',
      'X-Content-Type-Options: nosniff'),
    finding('Referrer-Policy', referrer, 7, strictReferrer ? 7 : 0,
      strictReferrer ? 'A política limita os dados de referência compartilhados.' : 'Evite expor caminhos completos em solicitações externas.',
      'Referrer-Policy: strict-origin-when-cross-origin'),
    finding('Permissions-Policy', permissions, 7, restricted.length === 3 ? 7 : restricted.length * 2,
      restricted.length === 3 ? 'Câmera, microfone e geolocalização estão desativados.'
        : 'Desative câmera, microfone e geolocalização se o site não precisar deles.',
      'Permissions-Policy: camera=(), microphone=(), geolocation=()')
  ];
  for (const [name, safe, fix, detail] of [
    ['Cross-Origin-Opener-Policy', ['same-origin', 'same-origin-allow-popups'], 'same-origin', 'Isole a janela de outras origens; teste fluxos que usam pop-ups.'],
    ['Cross-Origin-Resource-Policy', ['same-origin', 'same-site'], 'same-origin', 'Restrinja quem pode carregar o recurso; preserve compartilhamentos legítimos.'],
    ['Cross-Origin-Embedder-Policy', ['require-corp', 'credentialless'], 'require-corp', 'Se precisar de isolamento, valide CORS/CORP dos recursos externos antes de ativar.']
  ] as const) {
    const value = get(name);
    const valid = safe.some((token) => token === value?.toLowerCase());
    findings.push(finding(name, value, 5, valid ? 5 : 0,
      valid ? 'A política entre origens está configurada.' : detail, `${name}: ${fix}`));
  }
  for (const name of ['Server', 'X-Powered-By', 'X-AspNet-Version']) {
    const value = get(name);
    if (value) findings.push(finding(name, value, 0, 0,
      'O cabeçalho expõe informações da infraestrutura sem necessidade.',
      `# Remova o cabeçalho ${name} no servidor ou proxy.`, 'warning'));
  }
  return findings;
}
