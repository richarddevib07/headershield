'use strict';

const byId = (id) => document.getElementById(id);
const form = byId('audit-form');
const input = byId('domain');
const submit = byId('submit');
const status = byId('status');
const results = byId('results');
const historyKey = 'headershield.history.v1';
const statusLabels = { ok: 'OK', weak: 'Fraco', warning: 'Atenção', missing: 'Ausente' };
let report;

function element(tag, value, className) {
  const node = document.createElement(tag);
  if (value != null) node.textContent = value;
  if (className) node.className = className;
  return node;
}

function readHistory() {
  try {
    const history = JSON.parse(localStorage.getItem(historyKey) || '[]');
    if (Array.isArray(history)) return history.filter((item) => typeof item === 'string').slice(0, 4);
  } catch { /* O armazenamento pode estar desativado. */ }
  return [];
}

function renderHistory() {
  const target = byId('history');
  const history = readHistory();
  target.hidden = history.length === 0;
  target.replaceChildren(element('span', 'Recentes:'), ...history.map((domain) => {
    const button = element('button', domain);
    button.type = 'button';
    button.dataset.domain = domain;
    return button;
  }));
}

function remember(domain) {
  try {
    localStorage.setItem(historyKey, JSON.stringify([domain, ...readHistory().filter((item) => item !== domain)].slice(0, 4)));
  } catch { /* A auditoria não depende do histórico. */ }
  renderHistory();
}

function message(text, error = false) {
  status.textContent = text;
  status.hidden = !text;
  status.classList.toggle('error', error);
}

function timestamp(value) {
  return value ? new Intl.DateTimeFormat('pt-BR', { dateStyle: 'medium', timeZone: 'UTC' }).format(new Date(value)) : null;
}

async function copy(code, button) {
  try {
    await navigator.clipboard.writeText(code.textContent);
    button.textContent = 'Copiado!';
  } catch {
    const selection = window.getSelection();
    if (!selection) return;
    const range = document.createRange();
    range.selectNodeContents(code);
    selection.removeAllRanges();
    selection.addRange(range);
    button.textContent = 'Selecionado';
  }
}

function render(data) {
  const grade = byId('grade');
  grade.textContent = data.grade;
  grade.className = 'grade' + (data.score < 60 ? ' low' : data.score < 85 ? ' caution' : '');
  byId('target').textContent = data.finalUrl;
  byId('http-meta').textContent = `HTTP ${data.httpStatus ?? 'indisponível'} · HTTP → HTTPS ${data.upgraded ? 'detectado' : 'não detectado'}`;
  byId('score-label').textContent = `${data.score}/100 pontos`;
  byId('score').value = data.score;
  byId('redirects').hidden = !data.redirects.length;
  byId('redirect-list').replaceChildren(...data.redirects.map((item) => element('li', `${item.status} · ${item.from} → ${item.to}`)));

  const tls = data.tls;
  const fields = tls ? [
    ['Protocolo', tls.protocol], ['Cifra', tls.cipher], ['Emissor', tls.issuer], ['Nome comum', tls.subjectCN],
    ['Válido desde (UTC)', timestamp(tls.validFrom)], ['Válido até (UTC)', timestamp(tls.validTo)],
    ['Dias restantes', tls.daysRemaining], ['Nomes alternativos (SAN)', tls.sans],
    ['Validação', tls.authorized ? 'Certificado autorizado' : tls.authorizationError || 'Certificado não autorizado']
  ] : [['TLS', data.tlsError || 'Informações indisponíveis.']];
  byId('tls').replaceChildren(...fields.map(([name, value]) => {
    const node = element('div');
    node.append(element('dt', name), element('dd', value ?? '—'));
    return node;
  }));

  const headers = data.headers.map((header) => {
    const node = element('article', null, 'finding');
    const heading = element('div', null, 'finding-heading');
    heading.append(element('h3', header.name), element('span', statusLabels[header.status], 'pill ' + header.status));
    node.append(heading, element('p', header.detail));
    if (header.value !== null) node.append(element('code', header.value));
    return node;
  });
  byId('headers').replaceChildren(...(headers.length ? headers : [element('p', data.httpError || 'Nenhum cabeçalho disponível.')]));

  const tips = data.tips.map((tip) => {
    const node = element('article', null, 'finding');
    node.append(element('h3', tip.title), element('p', tip.detail));
    if (tip.snippet) {
      const box = element('div', null, 'code');
      const code = element('code', tip.snippet);
      const button = element('button', 'Copiar', 'button');
      button.type = 'button';
      button.setAttribute('aria-label', `Copiar exemplo: ${tip.title}`);
      button.addEventListener('click', () => void copy(code, button));
      box.append(code, button);
      node.append(box);
    }
    return node;
  });
  byId('tips').replaceChildren(...(tips.length ? tips : [element('p', 'Nenhuma recomendação para esta auditoria.')]));
  byId('overview').hidden = true;
  results.hidden = false;
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  const domain = input.value.trim();
  if (!domain || submit.disabled) return;
  submit.disabled = true;
  results.hidden = true;
  byId('overview').hidden = false;
  report = undefined;
  message('Auditando o destino…');
  try {
    const response = await fetch('/api/audit', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ domain }),
      signal: AbortSignal.timeout(15000)
    });
    const data = await response.json();
    if (!response.ok) {
      message(data.error || 'Não foi possível concluir a auditoria.', true);
      return;
    }
    render(data);
    report = data;
    remember(data.domain);
    message('Auditoria concluída. O relatório está abaixo.');
  } catch {
    message('Não foi possível conectar ao serviço de auditoria. Tente novamente.', true);
  } finally {
    submit.disabled = false;
  }
});

document.addEventListener('click', (event) => {
  const button = event.target.closest('button[data-domain]');
  if (!button || submit.disabled) return;
  input.value = button.dataset.domain;
  form.requestSubmit();
});

byId('export').addEventListener('click', () => {
  if (!report) return;
  const blob = new Blob([JSON.stringify(report, null, 2) + '\n'], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = element('a');
  link.href = url;
  link.download = `headershield-${report.domain.replace(/[^a-z\d.-]/gi, '_')}.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

renderHistory();
