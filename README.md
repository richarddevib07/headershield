# HeaderShield

**Auditoria defensiva de cabeçalhos HTTP e certificados TLS.** Consulte um domínio público pelo terminal, pelo painel web ou pela API. O relatório combina uma nota de **A+ a F** com os resultados individuais e recomendações em português, incluindo exemplos de cabeçalhos para copiar.

O HeaderShield mede a configuração observada em uma resposta HTTP. Ele não explora vulnerabilidades nem substitui uma revisão de segurança da aplicação.

## Início rápido

Requisitos: **Node.js 22+** e npm. O painel usa HTML, CSS e JavaScript locais, sem CDN. O servidor e o auditor usam apenas módulos nativos do Node.js em produção.

```sh
git clone https://github.com/richarddevib07/headershield.git
cd headershield
npm ci
npm run build
npm start
```

Abra **http://localhost:3000**. Informe um domínio ou escolha um dos exemplos, veja a nota, os cabeçalhos e o certificado e exporte o relatório em JSON. O histórico guarda apenas os quatro últimos domínios bem-sucedidos no armazenamento local do navegador. Use `PORT` para mudar a porta.

### CLI

```sh
node dist/cli.js github.com
node dist/cli.js https://example.com --json --timeout 8000
node dist/cli.js --help
```

Se preferir o comando `headershield`, execute `npm link` após compilar.

| Opção | Efeito |
| --- | --- |
| `--json` | Escreve o relatório completo em JSON; erros de auditoria saem em stderr. |
| `--timeout <ms>` | Prazo total entre 100 e 30.000 ms (padrão: 10.000 ms). |
| `--no-color` | Desativa as cores do relatório textual. |
| `--help` / `--version` | Exibe a ajuda ou a versão. |

Códigos de saída: **0** relatório gerado (independentemente da nota), **1** falha de auditoria e **2** argumentos inválidos.

### API

```sh
curl http://localhost:3000/api/health
curl 'http://localhost:3000/api/audit?domain=example.com'
curl http://localhost:3000/api/audit \
  -H 'Content-Type: application/json' \
  -d '{"domain":"https://example.com"}'
```

`GET /api/health` retorna `{"status":"ok"}`. Tanto `GET` quanto `POST /api/audit` retornam destino final, status HTTP, redirecionamentos, diagnósticos TLS, resultados de cabeçalhos, nota e recomendações. Erros retornam `{"error":"..."}`, por exemplo: **400** entrada ou destino inválido, **429** limite de auditorias simultâneas, **502** falha de acesso, **504** tempo esgotado.

## O que é avaliado

- **Cabeçalhos:** CSP, HSTS, X-Frame-Options (ou `frame-ancestors` na CSP), X-Content-Type-Options, Referrer-Policy, Permissions-Policy e COOP/CORP/COEP. Cabeçalhos que identificam componentes do servidor geram avisos sem alterar a nota.
- **TLS:** versão negociada, cifra, emissor, nome comum, SANs, datas, dias restantes e resultado da validação do certificado. Certificados com menos de 30 dias restantes geram uma recomendação de renovação.
- **Transporte:** segue até cinco redirecionamentos e registra a transição HTTP → HTTPS. Sem esquema explícito, tenta HTTPS primeiro; um domínio sem caminho ou consulta pode cair para HTTP se a negociação TLS não estiver disponível. Para uma auditoria que começa em HTTPS, a sondagem complementar verifica o redirecionamento direto da raiz HTTP para o host inicial ou final.

O serviço aceita somente HTTP/HTTPS em portas padrão e exige endereços públicos. Verifica o DNS em cada destino, rejeita qualquer endereço não público retornado e conecta ao IP já validado. A coleta HTTP sobre TLS exige um certificado autorizado; quando possível, um handshake separado apresenta o diagnóstico de um certificado não autorizado, sem enviar uma requisição HTTP nessa conexão.

### Como a nota é calculada

| Sinal | Pontos máximos |
| --- | ---: |
| CSP / HSTS | 18 / 12 |
| Proteção contra frames / MIME sniffing | 8 / 8 |
| Referrer-Policy / Permissions-Policy | 7 / 7 |
| COOP / CORP / COEP | 5 cada |
| Resposta em HTTPS / upgrade HTTP → HTTPS | 4 / 3 |
| Certificado autorizado e vigente / TLS 1.2 ou 1.3 | 10 / 8 |
| **Total** | **100** |

Alguns controles recebem crédito parcial. Sem HTTPS ou com certificado não validado, o máximo é **59**; se apenas o requisito de versão TLS não for atendido, o máximo é **74**.

| Nota | A+ | A | B | C | D | E | F |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Pontos | 95–100 | 85–94 | 75–84 | 60–74 | 45–59 | 30–44 | 0–29 |

A nota é uma heurística, não uma certificação. Ela vale para a URL e o instante medidos. A presença de `preload` não comprova inscrição na lista de pré-carregamento; a versão TLS negociada não enumera as versões que o servidor aceita. Teste políticas no contexto do site: HSTS para subdomínios, CSP e isolamento entre origens podem afetar integrações legítimas.

## Desenvolvimento e testes

```sh
npm run typecheck
npm test
```

Os testes unitários e de integração cobrem a análise HTTP/TLS, as faixas da nota, bloqueios de destinos não públicos, redirecionamentos, a API e a saída JSON do CLI. As respostas dos destinos são simuladas para que os testes não dependam da internet.
