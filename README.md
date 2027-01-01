# 🛡️ DNSentinela IA

App Android de **cibersegurança com IA local**: testa a configuração de DNS
de um domínio, escaneia os dispositivos da sua rede local (Wi-Fi), **simula
um ataque autorizado** contra o seu próprio site (hipóteses de entrada
validadas com prova segura, sem dano) e gera um relatório com score, achados
por severidade, caminho de entrada narrado e plano de correção priorizado.

> ⚠️ **Uso autorizado apenas.** Use somente em domínios e redes que são
> seus ou para os quais você tem permissão do responsável. O app exige a
> confirmação de autorização antes de qualquer scan e faz apenas testes
> **não destrutivos** com prova mínima: sem exploração destrutiva, sem
> força bruta/teste de senhas, sem DoS, sem exfiltrar dados, sem
> persistência — a simulação de ataque para "na porta" e mostra como
> entraria, para você corrigir antes de um atacante de verdade.

## 📥 Baixar o APK (GitHub Release)

1. Abra a aba **Releases** deste repositório.
2. Baixe o arquivo `dnsentinela-ia-vX.Y.Z.apk` da versão mais recente.
3. No Android, permita instalar de fontes desconhecidas para o navegador/
   gerenciador de arquivos e instale.

O APK do MVP é assinado com a **chave debug** do Android (instalável
direto, sem Play Store). Para publicar na Play Store ou distribuir
profissionalmente, troque pela sua keystore de release (ver abaixo).

## ✨ Funcionalidades

### 🎯 Simulação de ataque autorizado (v0.2.0+)
O agente pensa como atacante **no seu domínio** e valida hipóteses de
entrada com prova segura (GET/HEAD sequenciais, teto de requisições,
cancelável):
- **Bypass/exposição:** rotas e painéis que deveriam ser fechados
  (`.env`, `.git/HEAD`, backup de `wp-config`, `phpinfo`, `server-status`,
  Actuator, `/admin`, `/wp-admin`, phpMyAdmin, Tomcat Manager). A prova é
  só o status HTTP — **nenhum conteúdo sensível é baixado**. Linha de base
  anti-falso-positivo para sites catch-all/SPA.
- **Entrada sem criptografia:** HTTP puro entrega conteúdo ou redireciona
  para HTTPS?
- **Headers/cookies:** HSTS, CSP, anti-clickjacking, nosniff, Referrer-Policy;
  flags Secure/HttpOnly/SameSite (valor do cookie nunca é coletado).
- **Fingerprint + CVEs:** servidor/tecnologias/versões anunciados
  correlacionados com CVEs conhecidos (ex.: Apache 2.4.49/50, Heartbleed,
  PHP sem suporte), com confiança declarada e versão corrigida; detecção
  de WordPress pela página pública.
- **Cobertura multi-stack (v0.5.0):** não é só WordPress — fingerprint de
  **React/Next.js, Vue/Nuxt, Angular, SvelteKit, Node.js/Express/NestJS,
  Python/Django/Flask/FastAPI, Go, PHP/Laravel, Java/Spring/Tomcat, .NET,
  Ruby on Rails** e mais, por headers, nomes de cookie e marcas no HTML
  público. Para cada stack detectada (ou conjunto amplo, se nenhuma for
  reconhecida), enumeração das **rotas típicas** que um robô de ataque
  testaria: painéis, debug/health/actuator/pprof, swagger/OpenAPI/GraphQL
  e arquivos sensíveis da tecnologia (`.env`, `package.json`,
  `appsettings.json`, `web.config`, `composer.json`, `Gemfile.lock`,
  logs, backups...). CVEs por tecnologia quando há versão pública
  (ex.: Tomcat Ghostcat, jQuery antigo, IIS sem suporte, patch do
  Next.js CVE-2025-29927). Enumeração ampla de superfície, prova mínima:
  só status HTTP, sem baixar conteúdo e **sem testar senha**.
- **Anti-falso-positivo nas rotas 200 (v0.6.0):** site catch-all/SPA ou
  com página de erro customizada (soft-404) responde 200 para qualquer
  caminho — status sozinho não vira mais achado. Cada rota 200 é comparada
  pelos **metadados do HEAD** (Content-Type, tamanho, ETag — corpo nunca
  lido, conteúdo sensível nunca baixado) com duas linhas de base de rotas
  inexistentes: indistinguível da página genérica = falso positivo
  descartado e explicado; arquivo sensível respondendo `text/html` =
  inconclusivo para conferência manual; resposta distinta e compatível =
  exposição confirmada, mesmo em site catch-all. Mais rotas genéricas:
  `.env.production`, `.htpasswd`, `db.sql`/`dump.sql`, `config.json`,
  `.aws/credentials`, `wp-config.php`, `/admin`.
- **Identidade do servidor (v0.6.0):** IPs IPv4/IPv6 que atendem o domínio
  (principal + secundários e alias `www`) e registro público via
  **WHOIS/RDAP** (registrador, registro/expiração, última alteração,
  status/trava de transferência, nameservers) — para conferir se domínio
  e IPs são mesmo os seus e se nada foi alterado sem você saber. Nenhum
  dado pessoal de registrante é coletado.
- **Plano de blindagem (v0.6.0):** o relatório ordena as correções por
  explorabilidade ("feche nesta ordem"), cada item com seu **reteste**
  para confirmar o fechamento na execução seguinte (antes/depois).
- **CSP fraca (v0.22.0):** ter `Content-Security-Policy` não basta — o agente lê a política da página inicial e acusa MÉDIO quando `script-src`/`default-src` aceita `'unsafe-inline'` (sem nonce/hash), `'unsafe-eval'`, curinga, `data:`/`blob:` ou `http:` p/ script, ou quando não há diretiva de script: um XSS injetado executaria com a sessão da vítima. Nenhum payload enviado, só leitura do header.
- **Anti-clickjacking fraco (v0.24.0):** ter `X-Frame-Options`/`frame-ancestors` não basta — o agente acusa `ALLOWALL` e `frame-ancestors *` (MÉDIO, qualquer site embute a página logada e captura cliques), `ALLOW-FROM` obsoleto, valor inválido ignorado pelo navegador e `frame-ancestors http:`/`data:`/`blob:`. A CSP tem precedência sobre o X-Frame-Options, então `frame-ancestors *` anula até um `DENY`. Só leitura dos headers já recebidos.
- **CORP/COEP fraco (v0.28.0):** o agente acusa `Cross-Origin-Resource-Policy: cross-origin` (MÉDIO — qualquer site pode embutir/carregar o recurso) e valores inválidos de CORP/COEP que o navegador ignora. Ausência dos headers não é acusada. Só leitura dos headers já recebidos.
- **Cache público com cookie (v0.29.0):** o agente acusa `Cache-Control: public`/`s-maxage` numa resposta que define cookie (MÉDIO — CDN/proxy compartilhado pode entregar a página personalizada a outro visitante) e diretiva numérica inválida ignorada pelo cache. `public` sem cookie e ausência do header não são acusados. Só leitura dos headers já recebidos.
- **DKIM publicado mas enfraquecido (v0.38.0):** chave presente não basta — o auditor acusa MÉDIO quando o seletor está em modo de teste (`t=y`: falha de assinatura não é punida) ou com `k=`/`v=` inválidos que fazem o verificador ignorar a chave, e BAIXO com `h=sha1` sem sha256, `g=*` ou `v=DKIM1` fora do início. Só leitura do TXT já consultado.
- **sitemap.xml como vitrine indevida (v0.42.0):** o agente lê o `/sitemap.xml` público (nenhuma URL listada é acessada) e acusa quando ele anuncia login/admin/staging/backup/interno (BAIXO) ou URL com token/senha na query (MÉDIO, valor mascarado no relatório). Só página pública não é acusada e resposta catch-all sem `<loc>` é inconclusiva.
- **change-password apontando p/ fora (v0.44.0):** o agente pede `/.well-known/change-password` sem seguir o redirect nem acessar formulário e acusa destino em http://, esquema executável ou segredo na query (MÉDIO, valor mascarado), domínio externo a confirmar ou redirect p/ a raiz (BAIXO). Destino https no próprio domínio/subdomínio é boa prática.
- **Timing-Allow-Origin aberto (v0.45.0):** `Timing-Allow-Origin: *` libera qualquer site a ler os tempos detalhados do recurso (DNS/conexão/TLS/primeiro byte) e inferir existência/cache/tamanho por canal lateral (BAIXO); lista fechada de origens próprias é o uso legítimo. Só leitura do header, nenhuma medição feita.
- **NEL pendurado ou excessivo (v0.48.0):** o header `NEL` manda o navegador relatar erros de rede ao grupo do `report_to`; grupo que `Report-To`/`Reporting-Endpoints` não definem, `max_age` ausente/zero ou `success_fraction=1` (trilha completa de navegação do visitante) vira achado BAIXO. Grupo definido com retenção e amostragem é o uso legítimo. Só leitura dos headers, nenhum relatório enviado.
- **Server-Timing expõe o backend (v0.49.0):** o header `Server-Timing` publica a quebra de tempos das etapas internas; métricas nomeadas de banco/cache/auth/upstream ou muitas etapas viram achado BAIXO, e `desc=` com hostname/IP interno vira MÉDIO. Métrica genérica de total é o uso legítimo. Só leitura do header, nenhuma medição feita.
- **Código externo sem SRI (v0.57.0):** script/CSS carregado de outro host sem `integrity` válido (sha256/384/512) vira achado (script MÉDIO, só CSS BAIXO) — CDN comprometida executa na origem do site, na sessão do visitante. Próprio host/subdomínio e recurso relativo não são acusados; evidência só com tag e host, nenhum recurso buscado.
- **Conteúdo misto na página HTTPS (v0.56.0):** o agente lê o HTML público já baixado e acusa script/iframe/formulário em `http://` (ALTO — interceptador altera código que roda na origem segura ou lê o envio) e imagem/vídeo/áudio em `http://` (MÉDIO). Link de navegação e localhost não são acusados; evidência só com tag e host, nenhum recurso buscado.
- **NS sem diversidade (v0.55.0):** 2+ servidores NS todos sob o mesmo domínio-pai (ns1/ns2 do mesmo provedor) viram achado BAIXO — queda ou comprometimento desse provedor derruba site e e-mail juntos, sem segundo caminho de resolução. NS de provedores distintos não é acusado. Só leitura dos registros coletados.
- **Origin-Agent-Cluster sem isolamento (v0.54.0):** `Origin-Agent-Cluster: ?0` abre mão do isolamento por origem e compartilha agent cluster/processo com os subdomínios irmãos — um blog/staging comprometido fica no mesmo processo do site principal (BAIXO); valor inválido é ignorado pelo navegador. `?1` é a boa prática. Só leitura do header.
- **Header Refresh p/ destino fraco/externo (v0.53.0):** `Refresh` salta o visitante p/ outra página sem clique; destino em http://, domínio externo imediato, esquema executável ou segredo na query (mascarado) vira MÉDIO, externo tardio e sintaxe inválida viram BAIXO. Recarregar a própria página ou https no próprio domínio não é acusado. Só leitura do header, nenhum salto seguido.
- **Client Hints de alta entropia (v0.52.0):** `Accept-CH` pedindo modelo do aparelho, versão exata do sistema, memória/rede/tela vira achado (MÉDIO com 4+ hints ou `Critical-CH` forçando entregar na requisição repetida); hints de baixa entropia não são acusados. É material de fingerprinting sem cookie. Só leitura dos headers.
- **Pinagem obsoleta HPKP/Expect-CT (v0.51.0):** `Public-Key-Pins` ainda publicado vira achado (MÉDIO com `max-age` de 30+ dias, `includeSubDomains` ou `report-uri` em http://); `Public-Key-Pins-Report-Only` e `Expect-CT` viram BAIXO. São headers removidos/descontinuados: pin errado tranca o visitante fora sem proteger. Só leitura dos headers.
- **Header Link fraco/externo (v0.50.0):** `Link` com preload/modulepreload de script/style em `http://` vira MÉDIO, código de host externo sem integridade e prerender/prefetch externo viram BAIXO; preload dos próprios arquivos em https é legítimo. Só leitura do header, nenhum recurso buscado.
- **Relatórios p/ endpoint fraco/externo (v0.47.0):** `Report-To`/`Reporting-Endpoints` mandam o navegador enviar relatórios (URL/IP/user-agent do visitante) ao endpoint declarado; endpoint em http:// ou host externo a confirmar vira achado BAIXO, e header sem URL válida é monitoração que não monitora. Coletor https no próprio domínio é o uso legítimo. Só leitura dos headers, nenhum relatório enviado.
- **Alt-Svc fraco/externo (v0.46.0):** `Alt-Svc` anunciando alternativa sem TLS (`h2c`) a partir de origem HTTPS ou apontando o tráfego p/ host externo (CDN esquecida pode responder pelo domínio) vira achado BAIXO; `h3=":443"` na mesma origem é o uso legítimo. Só leitura do header, nenhuma conexão à alternativa.
- **security.txt que não cumpre o papel (v0.43.0):** o agente lê o `/.well-known/security.txt` público (nenhum contato é acessado) e acusa BAIXO quando falta Contact, o Contact é só http://, falta Expires, ele venceu, está inválido ou a mais de 1 ano (RFC 9116). Arquivo válido é boa prática registrada; catch-all sem campos é inconclusivo.
- **robots.txt como mapa (v0.41.0):** o agente lê o `/robots.txt` público (nenhuma rota listada é acessada) e acusa quando o `Disallow` entrega rotas sensíveis (backup, config, staging, interno, dump — BAIXO; `.env`/`.git`/token na URL — MÉDIO). Disallow comum (carrinho, busca, `/wp-admin/`) não é acusado e resposta catch-all sem diretivas é inconclusiva.
- **CNAME pendurado / takeover (v0.40.0):** o auditor lê o CNAME do domínio e do `www` e confere se o alvo ainda resolve; alvo apagado em serviço reivindicável (GitHub Pages, Heroku, S3, Azure, Netlify, Vercel…) é ALTO — quem reivindicar o nome passa a responder pelo subdomínio oficial. Alvo desconhecido que não resolve é MÉDIO; alvo que resolve não é acusado. Só consulta DNS pública, nada é reivindicado.
- **DNS curinga (v0.39.0):** uma consulta pública a subdomínio aleatório inexistente; se resolver, existe `*.domínio` e qualquer nome sob o domínio "existe" — achado BAIXO (facilita phishing com subdomínio oficial e mascara takeover; pode ser intencional em SaaS multi-tenant), com a evidência da sonda e reteste NXDOMAIN.
- **SPF presente mas quebrado (v0.37.0):** ter `v=spf1` não basta — o auditor de DNS acusa MÉDIO quando há 2+ registros SPF no domínio ou mais de 10 mecanismos com consulta DNS (`include`/`a`/`mx`/`ptr`/`exists`/`redirect`, limite da RFC 7208): o provedor retorna permerror e trata o domínio como sem SPF. Perto do limite (8–10), `ptr` obsoleto e `redirect` junto de `all` (ignorado) são BAIXO. Só leitura dos TXT já consultados.
- **DMARC forte só em parte (v0.36.0):** `p=reject` não basta — o auditor de DNS acusa `pct<100` (a política vale só p/ aquela fração das mensagens que falham; o resto é entregue; `pct=0` é MÉDIO), `sp` mais fraco que `p` (subdomínio falsificado, ex.: `pagamentos.seudominio`, passa mesmo com o domínio em reject) e `p`/`sp`/`pct` inválidos que fazem o provedor ignorar a política. Só leitura do TXT já consultado.
- **CAA que não restringe emissão (v0.35.0):** ter CAA não basta — o auditor de DNS acusa MÉDIO quando o CAA não tem `issue`/`issuewild` (só `iodef`: qualquer CA continua podendo emitir certificado p/ o domínio), e BAIXO quando há muitas CAs autorizadas, falta `iodef` (ninguém é avisado da recusa) ou há tag desconhecida com flag crítica que pode travar a renovação. `issue ";"` (bloqueia toda emissão) vira fato. Só leitura dos registros já consultados.
- **CSP sem base-uri/form-action/object-src (v0.34.0):** `base-uri` e `form-action` não herdam de `default-src` — sem declará-las, mesmo com a CSP fechada um `<base href>` injetado muda links/scripts relativos e formulário alterado envia dados p/ fora; sem `object-src 'none'`, `<object>`/`<embed>` segue permitido. O agente acusa BAIXO com a correção pronta (`base-uri 'self'; form-action 'self'; object-src 'none'`). Só leitura do header já recebido.
- **CSP só em modo relatório (v0.33.0):** o agente acusa MÉDIO quando a única CSP é `Content-Security-Policy-Report-Only`, sem `Content-Security-Policy`: o navegador só observa/avisa e não bloqueia script injetado nem embutimento — parece proteção sem ser (e sem `report-uri`/`report-to`, nem o aviso sai). Report-Only ao lado da CSP que bloqueia é encenação legítima e não é acusado. Só leitura dos headers já recebidos.
- **Headers legados perigosos (v0.32.0):** o agente acusa `X-XSS-Protection: 1`/`1; mode=block` (filtro anti-XSS legado abusável — recomendado `0`, com CSP cuidando do XSS), valor inválido ignorado pelo navegador e `X-Permitted-Cross-Domain-Policies: all` (MÉDIO — qualquer domínio lê dados via cliente legado Flash/PDF). Só leitura dos headers já recebidos.
- **CORS sem Vary: Origin (v0.31.0):** quando o CORS reflete/libera uma origem específica, o agente acusa a ausência de `Vary: Origin` (MÉDIO com credenciais, BAIXO sem — CDN/proxy compartilhado pode guardar a resposta de uma origem e entregá-la p/ outra, envenenando o cache). Curinga `*` não exige Vary e `Vary: *` protege. Só leitura dos headers da sonda CORS.
- **Rede privada liberada / PNA (v0.30.0):** o agente acusa `Access-Control-Allow-Private-Network: true` junto de CORS que libera origem externa (ALTO — site público usa o navegador da vítima como ponte p/ alvo em rede privada/local/homologação); sozinho vira conferência de necessidade (BAIXO) e valor inválido é apontado como ignorado. Só leitura do header da sonda CORS, nenhuma requisição p/ rede local.
- **Permissions-Policy/COOP fraco (v0.27.0):** o agente acusa recurso sensível (câmera, microfone, geolocalização, pagamento, USB, Bluetooth…) liberado para `*` no `Permissions-Policy` (MÉDIO — qualquer iframe embutido pode pedir em nome do site), `Cross-Origin-Opener-Policy: unsafe-none` e valor de COOP inválido. Ausência dos headers não é acusada. Só leitura dos headers já recebidos.
- **Referrer-Policy/nosniff fraco (v0.26.0):** ter o header não basta — o agente acusa `Referrer-Policy: unsafe-url` (MÉDIO, URL completa com query/token enviada a qualquer destino, inclusive HTTP), `no-referrer-when-downgrade`, valor inválido ignorado pelo navegador e `X-Content-Type-Options` diferente de `nosniff` exato. Só leitura dos headers já recebidos.
- **Cookies fracos (v0.25.0):** parse de verdade dos atributos do `Set-Cookie` (valor nunca lido/guardado; valor contendo "secure" não conta como flag) — acusa `SameSite=None` sem `Secure`, prefixos `__Host-`/`__Secure-` sem cumprir as regras (navegador descarta o cookie), flags ausentes e validade maior que 400 dias.
- **HSTS fraco (v0.23.0):** ter `Strict-Transport-Security` não basta — o agente acusa quando `max-age` é 0/ausente (MÉDIO, HSTS desligado), menor que 180 dias, sem `includeSubDomains`, ou `preload` sem os requisitos: o rebaixamento para HTTP volta pela expiração ou pelo subdomínio. Só leitura do header já recebido.
- **Redirecionamento aberto (v0.21.0):** o agente pede a raiz com parâmetros de retorno comuns (`next`/`url`/`returnUrl`) apontando p/ um domínio de teste inexistente (`.example`) e lê só o header `Location`, sem seguir o redirect. Se o servidor manda o visitante p/ fora, é achado MÉDIO (link com o domínio oficial desembocando em site falso — phishing); redirect relativo ou p/ destino fixo do site não vira achado.
- **Métodos HTTP perigosos (v0.20.0):** o agente manda um único `OPTIONS` na raiz e lê só o header `Allow`/`Public` — nunca envia o método perigoso. `CONNECT` anunciado é ALTO (risco de proxy aberto), `TRACE`/`TRACK` é MÉDIO (XST), `PUT`/`DELETE`/`PATCH` na raiz é alerta BAIXO p/ conferir autenticação (pode ser API legítima); sem `Allow` é inconclusivo, sem falso positivo.
- **CORS permissivo (v0.19.0):** o agente de ataque manda uma sonda com `Origin` externo de teste (`.example`) e lê só os headers CORS da resposta: refletir qualquer origem com credenciais é achado ALTO (site de terceiro lê respostas autenticadas no navegador da vítima), refletir sem credenciais é MÉDIO, curinga com credenciais é configuração contraditória; curinga público e origem não liberada viram fato, sem falso positivo. Nenhuma credencial enviada, nenhum corpo lido.
- **Resumo executivo do agente (v0.17.0):** todo relatório abre com veredito em uma frase (proporcional à pior severidade), contagem de portas por severidade, as 3 prioridades por explorabilidade com a correção de cada uma e o próximo passo concreto (corrigir o item 1 e retestar até sumir da comparação antes/depois) — leitura p/ dono/empresa sem precisar caçar no relatório inteiro.
- **Ícone do app (v0.16.0):** ícone adaptativo próprio (escudo sentinela em vetor, fundo azul-noite, check âmbar), com versão redonda e monocromática p/ ícones temáticos do Android 13+ — nada de ícone padrão na tela inicial.
- **Fabricante por MAC/OUI (v0.15.0):** redes Wi-Fi visíveis mostram o BSSID do AP com o fabricante provável (tabela OUI embutida, offline: TP-Link, Ubiquiti, MikroTik, Espressif, Raspberry Pi etc.), dispositivos BLE e Bluetooth pareados ganham o fabricante quando o endereço é real; endereço aleatório/rotativo é marcado como não identificável e OUI fora da tabela como desconhecido — sem chute. Na LAN o Android segue sem expor MAC sem root.
- **DANE/TLSA + BIMI (v0.14.0):** o auditor procura TLSA do site (`_443._tcp`) e dos MX (`_25._tcp`, até 3) e o BIMI (`default._bimi`): TLSA malformado, DANE sem DNSSEC (não protege), matching type 0 frágil na renovação, BIMI sem logo/DMARC fraco/sem VMC — e avisa quando o DMARC forte já destrava o BIMI. Fecha as checagens DNS extras do roadmap (DKIM, MTA-STS, TLS-RPT, DANE, BIMI).
- **Exportar PDF (v0.13.0):** botão na aba Relatório gera o PDF A4 paginado no próprio aparelho (sem rede, sem dependência) e você escolhe onde salvar pelo seletor de arquivos do Android — nenhuma permissão de armazenamento é pedida. O PDF traz o mesmo relatório, com o aviso de uso autorizado no topo.
- **Evolução do score (v0.12.0):** na aba Relatório, cada alvo com 2+
  execuções ganha uma linha do tempo do score em blocos (sparkline, escala
  fixa 0–100 p/ não exagerar variação pequena), primeira → última com a
  variação, melhor/pior e achados acionáveis na última — a leitura rápida
  de "está melhorando?" entre correção e reteste, só com o histórico local.
- **Testes unitários no repositório (v0.11.0):** `app/src/test/.../PureLogicTest.java` cobre as regras críticas da lógica pura — escopo autorizado (subdomínio, curinga, CIDR, truque de sufixo), anti-falso-positivo (catch-all idêntico, arquivo distinto, HTML inconclusivo), chave estável/comparação do histórico e fingerprint/comparação de versões. Rode com `gradle testDebugUnitTest` (sem rede, sem Android).
- **BLE ao redor (v0.10.0):** scan passivo de ~8s dos anúncios públicos Bluetooth Low Energy (nome, sinal/distância provável, conectável, serviços anunciados, pareado ou não) com leitura de risco por dispositivo — sem conectar, parear ou ler dados. Permissão `BLUETOOTH_SCAN` com `neverForLocation`.
- **Escopo + termo de responsabilidade (v0.9.0):** registre os domínios/IPs autorizados (domínio cobre subdomínios; aceita `*.dominio`, IP e CIDR) e aceite o termo no cartão do topo. DNS e ataque **só rodam em alvo dentro do escopo** — fora da lista, o app recusa antes de qualquer sonda. Escopo, data do aceite e alvo entram no relatório como **trilha de auditoria** (base p/ empresas testarem homologação com responsabilidade registrada).
- **E-mail anti-spoofing completo (v0.8.0):** além de SPF/DMARC, o auditor de DNS procura DKIM nos seletores comuns (chave revogada/curta sinalizada, com aviso de que o provedor pode usar outro seletor), MTA-STS e TLS-RPT.
- **Histórico + comparação antes/depois (v0.7.0):** cada execução (DNS, rede
  ou ataque) fica guardada **só no aparelho** (últimas 30, com botão de
  limpar). Ao rodar de novo no mesmo alvo, o resultado e o relatório mostram
  o que **✅ fechou**, o que **🔴 continua aberto** e o que é **🆕 novo**,
  com a variação do score — a prova do reteste depois da correção. A
  comparação usa chave estável por achado (rota/CVE preservados, versão
  numérica ignorada), então atualizar o WordPress não finge achado novo.
- **TLS:** certificado vencido/perto de vencer, emissor, cifra e handshake
  TLS 1.0/1.1 ainda aceito.
- Cada hipótese tem veredito (confirmada/refutada/inconclusiva) e cada
  achado traz **"como entrou"**, evidência mínima, correção e **reteste
  guiado** para confirmar o fechamento.
- **Modo homologação (v0.4.0):** declare que o alvo é seu ambiente de testes
  e o ataque controlado real roda com escopo registrado no relatório e
  intensidade controlada — sondas de verdade, nada mockado, validação parando
  na prova segura (sem extração, persistência ou dano). Senha de conta de
  teste nunca é pedida nem guardada.
- **Cadeia de ataque correlacionada (v0.3.0):** a IA local liga os achados
  no caminho que um atacante usaria (ex.: arquivo exposto → credenciais →
  painel; HTTP puro + cookie fraco → interceptação de sessão), com
  confiança da correlação e a correção que **quebra a cadeia primeiro**.
  O plano de ação do relatório é priorizado por **explorabilidade**
  prática de cada achado, não só pela severidade.

### 🌐 Auditoria de DNS
- Consultas via DNS-over-HTTPS (dns.google): **A, AAAA, NS, MX, TXT, SOA, CAA**
  e o TXT de `_dmarc`.
- Verificações: **SPF** (ausente, `+all`, `?all`, `~all`, incoerência com MX),
  **DMARC** (ausente, `p=none/quarantine/reject`, sem `rua=`),
  **CAA ausente**, **NS único**, **DNSSEC** (flag AD), domínio sem A/AAAA,
  possível segredo vazado em TXT público.
- **Teste de resolvedor aberto** (opcional): informe o IP do seu servidor
  DNS e o app faz uma única consulta UDP padrão para ver se ele responde
  recursão para qualquer cliente (risco de amplificação).

### 📡 Rede local e conectividade (v0.4.0)
- **Painel de conectividade:** Wi-Fi ligado/desligado e rede atual (SSID, IP,
  gateway, banda/canal, sinal), rede móvel **3G/4G/5G** + operadora e
  **Bluetooth** ligado/desligado com dispositivos pareados — com permissões
  Android corretas e degradação graciosa quando negadas.
- **Scanner sem Wi-Fi:** lista as **redes Wi-Fi visíveis** ao redor mesmo sem
  estar conectado a nenhuma, com segurança (aberta/WEP/WPA2/WPA3), canal e
  sinal; rede aberta/WEP é marcada como risco.
- **Modo promíscuo (honesto):** o Android comum não expõe captura
  promíscua/monitor para apps sem root e hardware/driver compatível. O app
  mostra esse limite e usa as alternativas permitidas — nunca finge captura
  nem intercepta tráfego de terceiros.
- **Cartões de dispositivos:** cada aparelho encontrado vira um cartão com
  nome, IP, tipo provável, serviços/portas e **as brechas dele** com
  severidade e correção (MAC/fabricante não é exposto pelo Android sem root).
- Detecta IP/gateway do Wi-Fi e varre **somente a sub-rede privada /24**
  atual (10/8, 172.16/12, 192.168/16). Rede pública é recusada.
- Lista dispositivos que respondem, hostname reverso quando houver e
  portas comuns abertas (21, 22, 23, 53, 80, 443, 445, 554, 1883, 3389,
  8080, 8443, 9100), com concorrência limitada e timeouts curtos.
- Sinaliza riscos: **Telnet, FTP, SMB, RDP, MQTT sem TLS, câmera RTSP,
  HTTP sem HTTPS, impressora exposta**.

### 🤖 IA local (honestidade sobre o MVP)
O motor atual é **heurístico e offline** (`LocalAiAnalyzer`): regras de
especialista que rodam 100% no aparelho, geram **score 0–100**, achados
🔴 crítico / 🟠 alto / 🟡 médio / 🔵 baixo / ℹ️ info, explicação de
impacto e correção recomendada em pt-BR.

**Ainda não é um LLM embutido.** A interface `AiAnalyzer` foi feita para
plugar depois, sem reescrever o app:
- modelo de linguagem local (ex.: Gemma via MediaPipe LLM Inference), ou
- API externa de IA com a chave do próprio usuário.

**LLM plugável opcional (v0.18.0):** na aba Relatório dá para configurar um
endpoint compatível com a API da OpenAI — servidor local do próprio usuário
(ex.: Ollama/LM Studio na rede dele) ou provedor externo com a chave dele.
Desligado por padrão; só ao tocar em "Pedir parecer da IA externa" o app envia
o **resumo dos achados** (título, severidade, evidência curta, correção) e
anexa o parecer ao relatório, com a origem declarada. A chave fica só no
aparelho e nunca entra no relatório; sem configurar, nada sai do aparelho.

### 📋 Relatório
- Relatório em **Markdown** com data, alvo, score, dados coletados,
  achados e plano de ação priorizado.
- Botões **Compartilhar** e **Copiar**; o último relatório fica salvo
  no aparelho (SharedPreferences).

## 🏗️ Arquitetura

Java puro, **sem dependências externas**, UI programática, tema escuro.

```
app/src/main/java/com/rtzd/dnsentinela/
├── MainActivity.java      UI (abas DNS / Rede / Ataque / Relatório)
├── AttackAgent.java       agente de ataque autorizado (hipóteses + prova segura)
├── AttackChain.java       correlação de achados em cadeia de ataque + explorabilidade
├── DnsAuditor.java        coleta DNS (DoH + teste de resolvedor aberto)
├── NetworkScanner.java    descoberta na sub-rede privada do Wi-Fi
├── Connectivity.java      painel de conectividade + redes Wi-Fi visíveis
├── AiAnalyzer.java        interface do motor de análise (plugável)
├── LocalAiAnalyzer.java   IA local heurística offline (MVP)
├── Finding.java           achado (severidade, impacto, correção)
├── ScanResult.java        resultado + score 0–100
├── ScopeRegistry.java     escopo autorizado + termo (porta antes de testar)
├── ScanHistory.java       histórico local + comparação antes/depois
└── ReportBuilder.java     relatório Markdown
```

- `applicationId`: `com.rtzd.dnsentinela`
- `minSdk 29` · `targetSdk/compileSdk 34` · AGP 8.5.2 · JDK 17
- Permissões: `INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`

## 🚀 CI/CD — como sai uma Release

Workflow: `.github/workflows/android-release.yml`

- **Push na `main`** ou **workflow_dispatch**: compila o APK e sobe como
  artefato do workflow.
- **Tag `v*`**: compila e publica **GitHub Release** com o asset
  `dnsentinela-ia-<tag>.apk` anexado.

Para lançar uma versão:

```bash
# ajuste versionCode/versionName em app/build.gradle, commit, depois:
git tag v0.1.0
git push origin main --tags
```

A Release aparece sozinha na aba Releases com o APK para baixar.

### Assinatura de release (produção)
Hoje o APK usa a chave debug. Para assinar com sua keystore:
1. Gere a keystore e guarde-a fora do repositório (nunca versione).
2. No GitHub: *Settings → Secrets and variables → Actions* e crie
   `KEYSTORE_BASE64`, `KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`.
3. No workflow, decodifique a keystore e passe as credenciais ao Gradle;
   no `app/build.gradle`, crie `signingConfigs.release` lendo de
   variáveis de ambiente e aponte `buildTypes.release.signingConfig`
   para ela.

## 🛠️ Build local

```bash
gradle assembleDebug        # APK em app/build/outputs/apk/debug/
```

Nesta VM de desenvolvimento (daemon do Gradle com problema), existe o
`build.sh` manual (aapt2 + javac + d8 + zipalign + apksigner) que gera
`dnsentinela-ia.apk` na raiz do projeto.

## ⚠️ Limitações honestas

- IA é heurística offline, não LLM; a simulação de ataque valida hipóteses
  com prova mínima e para na porta — não explora, não baixa dados, não
  testa senhas. Correlação de CVE é por fingerprint público (banner pode
  mentir; distribuição pode ter backport) — confirme no servidor.
- DNSSEC é inferido pela flag AD do resolvedor DoH, não por validação
  completa da cadeia de confiança no aparelho.
- Scan de rede só enxerga quem responde na sub-rede /24 do Wi-Fi;
  aparelho silencioso/com firewall pode não aparecer. Confira também a
  lista DHCP do roteador.
- Histórico guarda o resumo das execuções (score e achados) e o último
  relatório completo; relatórios antigos completos ainda não.

## 🗺️ Roadmap

- [x] Agente de ataque autorizado v1: hipóteses, bypass/exposição, fingerprint + CVEs, narrativa "como entrou" e reteste (v0.2.0)
- [x] Cadeia de ataque correlacionada + priorização por explorabilidade (v0.3.0)
- [x] Painel de conectividade, scanner sem Wi-Fi, cartões de dispositivos e modo homologação (v0.4.0)
- [x] Histórico + comparação entre execuções (fechou ou continua aberto) (v0.7.0)
- [x] Escopo registrado + termo de responsabilidade com trilha de auditoria (v0.9.0)
- [x] Dispositivos BLE ao redor: scan passivo com risco por dispositivo (v0.10.0)
- [x] Testes unitários da lógica pura no repositório (v0.11.0)
- [ ] LLM local no aparelho (Gemma/MediaPipe) atrás da interface `AiAnalyzer`
- [x] Opção de API externa de IA com chave do usuário (LLM plugável, v0.18.0)
- [x] Evolução do score por alvo a partir do histórico (sparkline) (v0.12.0)
- [x] Exportar relatório em PDF (v0.13.0)
- [x] Checagens DNS extras: DKIM (seletores comuns), TLSA/DANE, MTA-STS, BIMI (v0.8.0/v0.14.0)
- [x] Identificação de fabricante por MAC (OUI) — AP Wi-Fi, BLE e pareados (v0.15.0)
- [x] Ícone adaptativo próprio (v0.16.0)
- [x] Resumo executivo priorizado no topo do relatório (v0.17.0)
- [x] Hipótese CORS: origem refletida/curinga com credenciais (v0.19.0)
- [x] Hipótese métodos HTTP: CONNECT/TRACE/escrita anunciados via OPTIONS (v0.20.0)
- [x] Hipótese open redirect: parâmetros de retorno p/ domínio externo (v0.21.0)
- [x] Hipótese CSP fraca: unsafe-inline/eval/curinga em script (v0.22.0)
- [x] Hipótese HSTS fraco: max-age curto/zero, sem includeSubDomains (v0.23.0)
- [x] Hipótese anti-clickjacking fraco: ALLOWALL/ALLOW-FROM/inválido, frame-ancestors aberto (v0.24.0)
- [x] Hipótese cookies fracos: parse de atributos, SameSite=None sem Secure, prefixos __Host-/__Secure- inválidos, validade >400 dias (v0.25.0)
- [x] Hipótese Referrer-Policy/nosniff fraco: unsafe-url, valor inválido ignorado (v0.26.0)
- [x] Hipótese Permissions-Policy/COOP fraco: recurso sensível p/ *, unsafe-none (v0.27.0)
- [x] Hipótese CORP/COEP fraco: cross-origin embutível, valor inválido ignorado (v0.28.0)
- [x] Hipótese cache público com cookie: public/s-maxage + Set-Cookie, diretiva inválida (v0.29.0)
- [x] Hipótese rede privada liberada (PNA): Allow-Private-Network true + CORS externo (v0.30.0)
- [x] Hipótese CORS sem Vary: Origin: cache compartilhado mistura origens (v0.31.0)
- [x] Hipótese headers legados perigosos: X-XSS-Protection ativo, cross-domain policies aberto (v0.32.0)
- [x] Hipótese CSP só em Report-Only: política que observa mas não bloqueia (v0.33.0)
- [x] Hipótese CSP sem base-uri/form-action/object-src: diretivas que não herdam (v0.34.0)
- [x] Hipótese CAA que não restringe emissão: sem issue, muitas CAs, sem iodef (v0.35.0)
- [x] Hipótese DMARC forte só em parte: pct<100, sp mais fraco, valores inválidos (v0.36.0)
- [x] Hipótese SPF presente mas quebrado: 2+ registros, >10 consultas DNS (permerror), ptr, redirect+all (v0.37.0)
- [x] Hipótese DKIM enfraquecido: t=y (teste), h=sha1, k=/v= inválidos, g=* (v0.38.0)
- [x] Hipótese DNS curinga: sonda a subdomínio aleatório, *.domínio ativo (v0.39.0)
- [x] Hipótese CNAME pendurado/takeover: www/domínio → serviço reivindicável sem resolver (v0.40.0)
- [x] Hipótese robots.txt como mapa de rotas sensíveis em Disallow (v0.41.0)
- [x] Hipótese sitemap.xml anunciando login/admin/staging ou URL com token (v0.42.0)
- [x] Qualidade do security.txt: Contact/Expires da RFC 9116 (v0.43.0)
- [x] Hipótese change-password: destino http/externo/com segredo na URL (v0.44.0)
- [x] Hipótese Timing-Allow-Origin: tempos detalhados p/ qualquer origem (v0.45.0)
- [x] Hipótese Alt-Svc: alternativa sem TLS ou host externo (v0.46.0)
- [x] Hipótese relatórios do navegador: endpoint http ou host externo (v0.47.0)
- [x] Hipótese NEL: grupo indefinido, sem retenção ou success_fraction=1 (v0.48.0)
- [x] Hipótese Server-Timing: métricas internas nomeadas ou desc= com host interno (v0.49.0)
- [x] Hipótese header Link: preload de código em http/externo ou prerender externo (v0.50.0)
- [x] Hipótese pinagem obsoleta: HPKP/Expect-CT ainda publicados (v0.51.0)
- [x] Hipótese Client Hints: Accept-CH/Critical-CH de alta entropia (v0.52.0)
- [x] Hipótese header Refresh: salto automático p/ http/externo (v0.53.0)
- [x] Hipótese Origin-Agent-Cluster: ?0 sem isolamento por origem (v0.54.0)
- [x] Hipótese NS sem diversidade: todos os NS sob o mesmo domínio-pai (v0.55.0)
- [x] Hipótese conteúdo misto: recurso http:// dentro da página HTTPS (v0.56.0)
- [x] Hipótese SRI ausente: script/CSS externo sem integrity válido (v0.57.0)
- [ ] Assinatura de release via secrets + publicação na Play Store

## 📄 Licença

Uso pessoal/educacional. Audite apenas o que você tem autorização
para testar.
