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
- [ ] Opção de API externa de IA com chave do usuário
- [x] Evolução do score por alvo a partir do histórico (sparkline) (v0.12.0)
- [x] Exportar relatório em PDF (v0.13.0)
- [ ] Checagens DNS extras: DKIM (seletores comuns), TLSA/DANE, MTA-STS, BIMI
- [ ] Identificação de fabricante por MAC (OUI) na rede local
- [ ] Assinatura de release via secrets + publicação na Play Store

## 📄 Licença

Uso pessoal/educacional. Audite apenas o que você tem autorização
para testar.
