# 🛡️ DNSentinela IA

App Android de **auditoria defensiva de cibersegurança** com análise de IA
rodando no próprio aparelho: testa a configuração de DNS de um domínio,
escaneia os dispositivos da sua rede local (Wi-Fi) e gera um relatório
com score, achados por severidade e plano de correção priorizado.

> ⚠️ **Uso autorizado apenas.** Use somente em domínios e redes que são
> seus ou para os quais você tem permissão do responsável. O app exige a
> confirmação de autorização antes de qualquer scan e faz apenas testes
> **não destrutivos** de configuração/exposição: sem exploração, sem
> força bruta, sem DoS, sem bypass.

## 📥 Baixar o APK (GitHub Release)

1. Abra a aba **Releases** deste repositório.
2. Baixe o arquivo `dnsentinela-ia-vX.Y.Z.apk` da versão mais recente.
3. No Android, permita instalar de fontes desconhecidas para o navegador/
   gerenciador de arquivos e instale.

O APK do MVP é assinado com a **chave debug** do Android (instalável
direto, sem Play Store). Para publicar na Play Store ou distribuir
profissionalmente, troque pela sua keystore de release (ver abaixo).

## ✨ Funcionalidades (MVP v0.1.0)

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

### 📡 Rede local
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
├── MainActivity.java      UI (abas DNS / Rede Local / Relatório)
├── DnsAuditor.java        coleta DNS (DoH + teste de resolvedor aberto)
├── NetworkScanner.java    descoberta na sub-rede privada do Wi-Fi
├── AiAnalyzer.java        interface do motor de análise (plugável)
├── LocalAiAnalyzer.java   IA local heurística offline (MVP)
├── Finding.java           achado (severidade, impacto, correção)
├── ScanResult.java        resultado + score 0–100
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

- IA do MVP é heurística offline, não LLM; não “ataca” nada — audita
  configuração e exposição de forma defensiva.
- DNSSEC é inferido pela flag AD do resolvedor DoH, não por validação
  completa da cadeia de confiança no aparelho.
- Scan de rede só enxerga quem responde na sub-rede /24 do Wi-Fi;
  aparelho silencioso/com firewall pode não aparecer. Confira também a
  lista DHCP do roteador.
- Sem histórico de relatórios ainda (só o último), sem PDF.

## 🗺️ Roadmap

- [ ] LLM local no aparelho (Gemma/MediaPipe) atrás da interface `AiAnalyzer`
- [ ] Opção de API externa de IA com chave do usuário
- [ ] Histórico de auditorias + comparação de score ao longo do tempo
- [ ] Exportar relatório em PDF
- [ ] Checagens DNS extras: DKIM (seletores comuns), TLSA/DANE, MTA-STS, BIMI
- [ ] Identificação de fabricante por MAC (OUI) na rede local
- [ ] Assinatura de release via secrets + publicação na Play Store

## 📄 Licença

Uso pessoal/educacional. Audite apenas o que você tem autorização
para testar.
