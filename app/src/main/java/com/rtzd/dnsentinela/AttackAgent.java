package com.rtzd.dnsentinela;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Agente de ataque autorizado v1 — pensa como atacante, prova sem dano.
 *
 * A partir do escopo (um domínio que o usuário declarou ser dele ou ter
 * autorização para testar), o agente levanta hipóteses de entrada e valida
 * cada uma com prova segura e mínima, parando "na porta":
 *
 *  1. Reconhecimento: página inicial HTTPS (headers, fingerprint do
 *     servidor/tecnologias, cookies, TLS/certificado).
 *  2. Hipótese "entrada sem criptografia": o HTTP puro redireciona para
 *     HTTPS ou entrega conteúdo?
 *  3. Hipótese "defesas do navegador ausentes": headers de segurança.
 *  4. Hipótese "versão vulnerável conhecida": fingerprint correlacionado
 *     com CVEs conhecidos (com confiança declarada — banner pode mentir
 *     e distribuição pode ter backport do patch).
 *  5. Hipótese "bypass/exposição": rotas e painéis que deveriam exigir
 *     autenticação ou nem existir publicamente (.env, .git, /admin,
 *     /wp-admin, phpMyAdmin, server-status, actuator...). A prova é só
 *     o status HTTP de um HEAD (ou GET sem ler o corpo): NENHUM conteúdo
 *     sensível é baixado, nenhum dado é acessado, nada é alterado.
 *  6. Hipótese "TLS fraco": handshake TLS 1.0/1.1 ainda aceito?
 *
 * Limites embutidos (pentest autorizado, sem dano):
 *  - somente requisições GET/HEAD sequenciais, com pausa entre elas,
 *    timeouts curtos e teto de requisições por execução;
 *  - sem brute force, sem teste de senhas, sem payload, sem exploração,
 *    sem criar conta, sem persistência, sem exfiltrar nada;
 *  - cookies: só o nome e as flags são relatados, nunca o valor;
 *  - cancelável a qualquer momento pelo usuário.
 *
 * Cada hipótese vira um veredito no relatório (confirmada / refutada /
 * inconclusiva) e cada achado traz o caminho de entrada narrado
 * ("como entrou"), evidência mínima, correção e reteste guiado.
 */
public class AttackAgent {

    public interface Progress {
        void onStep(String line);
    }

    private volatile boolean cancelled = false;
    private List<StackFingerprint.Hit> stackHits = new ArrayList<>();
    private int requests = 0;
    private static final int MAX_REQUESTS = 90;
    private static final int TIMEOUT_MS = 6000;
    private static final int PAUSE_MS = 120;

    public void cancel() { cancelled = true; }
    public boolean isCancelled() { return cancelled; }

    public String engineName() {
        return "Agente de ataque autorizado v3 multi-stack + anti-falso-positivo + identidade do servidor (heurístico local offline, prova segura sem dano)";
    }

    // ------------------------------------------------------------ orquestrador
    public ScanResult run(String domain, Progress progress) {
        return run(domain, progress, false);
    }

    /**
     * Ataque controlado real (sondas executadas de verdade, nada mockado).
     * Em modo homologação o usuário declara que o alvo é o ambiente de
     * testes dele: o escopo fica registrado no relatório e a intensidade
     * continua controlada (sequencial, teto de requisições, cancelável,
     * prova segura parando na porta — sem exploração invasiva, extração
     * de dados, persistência ou dano, mesmo em homologação).
     */
    public ScanResult run(String domain, Progress progress, boolean homologation) {
        ScanResult r = new ScanResult(homologation
                ? "Ataque controlado em homologação" : "Simulação de ataque autorizado", domain);
        List<String> verdicts = new ArrayList<>();
        step(progress, "🎯 Escopo confirmado pelo usuário: " + domain
                + " (somente este domínio; prova segura, sem dano).");
        if (homologation) {
            step(progress, "🧪 Modo homologação: ambiente de testes declarado pelo usuário. "
                    + "Sondas reais executadas com intensidade controlada; validação para na "
                    + "prova segura da falha, sem extrair dados nem alterar o sistema.");
            r.facts.add("Ambiente: homologação (declarado pelo usuário) — escopo " + domain
                    + ", intensidade controlada, sondas reais com prova segura.");
        }

        // 0) Identidade do servidor: IPs (principal + secundários) e
        // WHOIS/RDAP público — o domínio/IPs são mesmo os esperados?
        step(progress, "🪪 Identidade do servidor: IPs do domínio e registro WHOIS/RDAP…");
        for (String f : ServerIdentity.collect(domain)) r.facts.add(f);
        if (cancelled) return finish(r, verdicts, progress);

        // 1) Reconhecimento HTTPS
        step(progress, "🔎 Hipótese 1 — superfície web: o que o servidor entrega e revela?");
        Probe home = probe("https://" + domain + "/", "GET", true, true);
        if (home == null) {
            verdicts.add("Superfície HTTPS: INCONCLUSIVA (sem resposta em https://" + domain + "/)");
            add(r, Finding.Severity.MEDIO, "Site HTTPS não respondeu",
                    "GET https://" + domain + "/ não retornou resposta dentro do timeout.",
                    "Sem HTTPS funcionando, usuários podem cair em HTTP puro ou em erro — e o restante da simulação fica limitado.",
                    "Confira se o servidor web está no ar com certificado válido na porta 443 e rode a simulação de novo.",
                    10,
                    "1) Agente tentou abrir https://" + domain + "/ como um visitante comum. 2) Nenhuma resposta. Parou aqui, sem insistir.",
                    "Abra https://" + domain + " no navegador; depois rode esta simulação de novo.");
        } else {
            verdicts.add("Superfície HTTPS: respondeu HTTP " + home.status
                    + (home.redirects.isEmpty() ? "" : " após redirecionar: " + join(home.redirects, " → ")));
            r.facts.add("HTTPS / → HTTP " + home.status + " (" + home.finalUrl + ")");
            analyzeHeaders(domain, home, r);
            analyzeCookies(home, r);
            analyzeFingerprint(domain, home, r, verdicts);
            analyzeTls(domain, home, r, verdicts, progress);
            if (home.body != null && home.body.toLowerCase(Locale.ROOT).contains("index of /")) {
                add(r, Finding.Severity.ALTO, "Listagem de diretório aberta",
                        "A página inicial contém \"Index of /\" (listagem automática de arquivos).",
                        "Qualquer visitante enxerga a estrutura de arquivos do servidor e pode achar backups/configurações esquecidos.",
                        "Desative a listagem automática (Apache: Options -Indexes; nginx: autoindex off) e garanta uma página inicial.",
                        15,
                        "1) Agente abriu a página inicial. 2) Em vez de um site, o servidor listou os arquivos da pasta. Entrada demonstrada sem baixar nenhum arquivo.",
                        "Abra https://" + domain + "/ — deve aparecer o site, não a lista de arquivos. Rode a simulação de novo.");
                verdicts.add("Listagem de diretório: CONFIRMADA na página inicial");
            }
        }
        if (cancelled) return finish(r, verdicts, progress);

        // 2) HTTP puro
        step(progress, "🔎 Hipótese 2 — entrada sem criptografia: o HTTP puro entrega conteúdo?");
        Probe http = probe("http://" + domain + "/", "HEAD", false, false);
        if (http == null) {
            verdicts.add("HTTP puro: sem resposta (porta 80 fechada ou filtrada) — bom sinal");
            r.facts.add("HTTP / → sem resposta");
        } else if (http.status >= 300 && http.status < 400
                && http.location != null && http.location.toLowerCase(Locale.ROOT).startsWith("https://")) {
            verdicts.add("HTTP puro: redireciona para HTTPS (" + http.status + " → " + http.location + ") — hipótese refutada");
            r.facts.add("HTTP / → " + http.status + " → " + http.location);
        } else if (http.status == 200) {
            verdicts.add("HTTP puro: CONFIRMADO — entrega conteúdo sem criptografia (HTTP 200)");
            add(r, Finding.Severity.ALTO, "Site acessível sem criptografia (HTTP puro)",
                    "HEAD http://" + domain + "/ retornou HTTP 200, sem redirecionar para HTTPS.",
                    "Quem estiver na mesma rede (Wi-Fi público, provedor) pode ler e alterar o tráfego, inclusive sessões e formulários — caminho clássico de interceptação (MitM).",
                    "Redirecione todo o HTTP para HTTPS (301) no servidor e ative HSTS depois de validar.",
                    15,
                    "1) Agente pediu http://" + domain + "/ (sem o \"s\"). 2) O servidor entregou a página em texto puro, sem mandar para o HTTPS. É por essa porta que um interceptador entraria.",
                    "Abra http://" + domain + " — deve cair automaticamente no https://. Rode a simulação de novo.");
        } else {
            verdicts.add("HTTP puro: respondeu HTTP " + http.status + " (sem redirecionar para HTTPS)");
            r.facts.add("HTTP / → HTTP " + http.status
                    + (http.location != null ? " → " + http.location : ""));
        }
        if (cancelled) return finish(r, verdicts, progress);

        // 3) Rotas/painéis expostos (bypass de autenticação / exposição)
        step(progress, "🔎 Hipótese 3 — bypass/exposição: alguma rota que deveria ser fechada responde aberta?");
        probeExposedRoutes(domain, r, verdicts, progress);

        return finish(r, verdicts, progress);
    }

    private ScanResult finish(ScanResult r, List<String> verdicts, Progress progress) {
        // Hipóteses e vereditos entram como fatos (narrativa do agente).
        List<String> facts = new ArrayList<>();
        facts.add("Requisições feitas nesta simulação: " + requests
                + " (GET/HEAD sequenciais, prova mínima, nenhum conteúdo sensível baixado)");
        if (cancelled) facts.add("⚠️ Simulação cancelada pelo usuário antes de terminar.");
        for (String v : verdicts) facts.add("Hipótese — " + v);
        facts.addAll(r.facts);
        r.facts.clear();
        r.facts.addAll(facts);
        step(progress, cancelled ? "⏹️ Simulação cancelada."
                : "✅ Simulação concluída: " + r.findings.size() + " achado(s), score "
                        + r.score() + "/100.");
        return r;
    }

    // ------------------------------------------------------------ headers
    private void analyzeHeaders(String domain, Probe home, ScanResult r) {
        Map<String, String> h = home.headers;
        List<String> missing = new ArrayList<>();
        if (!h.containsKey("strict-transport-security")) missing.add("HSTS (Strict-Transport-Security)");
        if (!h.containsKey("content-security-policy")) missing.add("CSP (Content-Security-Policy)");
        if (!h.containsKey("x-frame-options")
                && !(h.containsKey("content-security-policy")
                     && h.get("content-security-policy").contains("frame-ancestors")))
            missing.add("proteção anti-clickjacking (X-Frame-Options ou CSP frame-ancestors)");
        if (!h.containsKey("x-content-type-options")) missing.add("X-Content-Type-Options: nosniff");
        if (!h.containsKey("referrer-policy")) missing.add("Referrer-Policy");

        if (!missing.isEmpty()) {
            boolean noHsts = !h.containsKey("strict-transport-security");
            add(r, noHsts ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                    "Headers de segurança ausentes",
                    "Faltando na resposta HTTPS: " + join(missing, "; ") + ".",
                    "Sem HSTS, a primeira visita pode ser rebaixada para HTTP; sem CSP/anti-clickjacking, fica mais fácil injetar script ou embutir o site numa página falsa.",
                    "Adicione no servidor: Strict-Transport-Security: max-age=31536000; includeSubDomains, Content-Security-Policy adequada ao site, X-Frame-Options: SAMEORIGIN (ou frame-ancestors), X-Content-Type-Options: nosniff e Referrer-Policy: strict-origin-when-cross-origin.",
                    noHsts ? 10 : 5,
                    "1) Agente abriu https://" + domain + "/ e leu os headers da resposta. 2) As defesas que o navegador deveria receber não vieram — um atacante usaria essa ausência, não uma falha do servidor.",
                    "Rode a simulação de novo: este achado deve sumir (ou encolher) após publicar os headers.");
        } else {
            r.facts.add("Headers de segurança: HSTS, CSP, anti-clickjacking, nosniff e Referrer-Policy presentes");
        }
    }

    private void analyzeCookies(Probe home, ScanResult r) {
        for (String setCookie : home.cookies) {
            // Só nome + flags: o VALOR do cookie nunca entra no relatório.
            String name = setCookie.split("=", 2)[0].trim();
            String low = setCookie.toLowerCase(Locale.ROOT);
            List<String> weak = new ArrayList<>();
            if (!low.contains("secure")) weak.add("sem Secure");
            if (!low.contains("httponly")) weak.add("sem HttpOnly");
            if (!low.contains("samesite")) weak.add("sem SameSite");
            if (!weak.isEmpty()) {
                boolean sessionLike = name.toLowerCase(Locale.ROOT).matches(".*(sess|auth|token|login).*");
                add(r, sessionLike ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                        "Cookie com flags fracas: " + name,
                        "Cookie \"" + name + "\" (" + join(weak, ", ") + "). Valor não coletado.",
                        "Sem Secure o cookie pode vazar em HTTP; sem HttpOnly um XSS lê a sessão; sem SameSite facilita CSRF.",
                        "Defina o cookie com Secure; HttpOnly; SameSite=Lax (ou Strict) no servidor/aplicação.",
                        sessionLike ? 10 : 4,
                        "1) Agente abriu a página inicial. 2) O servidor entregou o cookie \"" + name + "\" com flags fracas (" + join(weak, ", ") + "). O valor não foi lido nem guardado.",
                        "Rode a simulação de novo após ajustar as flags do cookie \"" + name + "\".");
            }
        }
    }

    // ------------------------------------------------------------ fingerprint + CVEs
    private void analyzeFingerprint(String domain, Probe home, ScanResult r, List<String> verdicts) {
        Map<String, String> h = home.headers;
        String server = h.get("server");
        String powered = h.get("x-powered-by");
        String aspnet = h.get("x-aspnet-version");
        if (server != null) r.facts.add("Fingerprint — Server: " + server);
        if (powered != null) r.facts.add("Fingerprint — X-Powered-By: " + powered);
        if (aspnet != null) r.facts.add("Fingerprint — X-AspNet-Version: " + aspnet);
        if (server == null && powered == null && aspnet == null)
            r.facts.add("Fingerprint — servidor não anuncia versão nos headers (bom)");

        String all = ((server == null ? "" : server) + " " + (powered == null ? "" : powered)
                + " " + (aspnet == null ? "" : aspnet)).toLowerCase(Locale.ROOT);

        // Correlação com CVEs conhecidos. Confiança sempre declarada:
        // banner pode estar desatualizado e a distribuição pode ter
        // aplicado o patch sem mudar o número da versão (backport).
        checkCve(r, verdicts, all, "apache", new String[]{"2.4.49", "2.4.50"},
                "CVE-2021-41773 / CVE-2021-42013",
                "Apache httpd 2.4.49/2.4.50 tem falha de path traversal que pode virar execução remota de código.",
                "Atualize o Apache httpd para 2.4.51 ou superior (ideal: versão estável atual) e reinicie o serviço.");
        checkCve(r, verdicts, all, "openssl", new String[]{"1.0.1", "1.0.1a", "1.0.1b", "1.0.1c", "1.0.1d", "1.0.1e", "1.0.1f"},
                "CVE-2014-0160 (Heartbleed)",
                "OpenSSL 1.0.1 até 1.0.1f vaza memória do servidor (chaves e sessões) pelo Heartbleed.",
                "Atualize o OpenSSL para uma versão suportada (3.x), gere certificado/chave novos e revogue o antigo.");
        checkCve(r, verdicts, all, "php", new String[]{"5.", "7.0", "7.1", "7.2", "7.3", "7.4", "8.0"},
                "versão de PHP sem suporte (EOL)",
                "PHP 5.x/7.x/8.0 não recebe mais correções de segurança; qualquer CVE novo fica aberto para sempre.",
                "Atualize o PHP para uma versão suportada (8.2+) e teste a aplicação; esconda o X-Powered-By (expose_php=Off).");

        // Versão anunciada em si já é informação útil para o atacante.
        if (server != null && server.matches(".*\\d+\\.\\d+.*")) {
            add(r, Finding.Severity.BAIXO, "Servidor anuncia a própria versão",
                    "Header Server: " + server,
                    "A versão exata facilita ao atacante escolher o exploit certo sem precisar sondar.",
                    "Esconda a versão: Apache ServerTokens Prod, nginx server_tokens off; remova X-Powered-By/X-AspNet-Version.",
                    4,
                    "1) Agente abriu a página inicial. 2) O próprio servidor contou o que é e a versão (" + server + "). Informação gratuita para quem ataca.",
                    "Rode a simulação de novo: o header Server não deve mais mostrar número de versão.");
        }

        // WordPress pela página pública (meta generator / wp-content).
        if (home.body != null) {
            Matcher m = Pattern.compile("(?i)name=[\"']generator[\"']\\s+content=[\"']WordPress\\s+([0-9.]+)")
                    .matcher(home.body);
            boolean wp = home.body.contains("wp-content/") || m.find();
            if (wp) {
                String ver = null;
                Matcher m2 = Pattern.compile("(?i)WordPress\\s+([0-9]+\\.[0-9]+(?:\\.[0-9]+)?)")
                        .matcher(home.body);
                if (m2.find()) ver = m2.group(1);
                r.facts.add("Fingerprint — WordPress detectado" + (ver != null ? " " + ver : " (versão não anunciada)"));
                verdicts.add("WordPress: detectado" + (ver != null ? " na versão " + ver : ""));
                add(r, Finding.Severity.INFO, "WordPress detectado" + (ver != null ? " (" + ver + ")" : ""),
                        "Sinais públicos de WordPress na página inicial" + (ver != null ? ", versão " + ver : "") + ".",
                        "WordPress é o alvo mais automatizado da internet: núcleo, temas e plugins desatualizados são a porta de entrada mais comum.",
                        "Mantenha núcleo/temas/plugins atualizados, remova plugins parados, ative atualização automática e 2FA no /wp-admin.",
                        0,
                        "1) Agente leu a página inicial pública. 2) Os sinais de WordPress" + (ver != null ? " " + ver : "") + " estavam no HTML — o mesmo que um robô de ataque lê.",
                        "Confira em Painel → Atualizações se está tudo na última versão e rode a simulação de novo.");
            }
        }

        // Multi-stack (v0.5.0): React/Next, Node/Nest, Python/Django/
        // Flask/FastAPI, Go, PHP/Laravel, Java/Spring, .NET, Vue/Nuxt,
        // Angular, Rails etc. — sinais públicos (headers, nome de
        // cookie, marcas no HTML), com evidência e confiança.
        List<String> cookieNames = new ArrayList<>();
        for (String c : home.cookies) cookieNames.add(c.split("=", 2)[0].trim());
        stackHits = StackFingerprint.detect(h, home.body, cookieNames);
        if (stackHits.isEmpty()) {
            r.facts.add("Fingerprint multi-stack: nenhuma stack reconhecida nos sinais públicos — enumeração ampla de rotas típicas será usada");
            verdicts.add("Stack: não reconhecida pelos sinais públicos (enumeração ampla)");
        } else {
            for (StackFingerprint.Hit hit : stackHits) {
                r.facts.add("Stack detectada: " + hit.stack
                        + (hit.version != null ? " " + hit.version : "")
                        + " — evidência: " + hit.evidence + " (confiança " + hit.confidence + ")");
            }
            verdicts.add("Stacks detectadas: " + stackHits.size()
                    + " (ver fatos) — rotas típicas de cada uma serão enumeradas");
            StringBuilder names = new StringBuilder();
            for (StackFingerprint.Hit hit : stackHits) {
                if (names.length() > 0) names.append(", ");
                names.append(hit.stack).append(hit.version != null ? " " + hit.version : "");
            }
            add(r, Finding.Severity.INFO, "Tecnologias detectadas: " + names,
                    "Sinais públicos (headers, nomes de cookie, marcas no HTML) indicam: " + names + ".",
                    "Cada tecnologia tem painéis, endpoints de debug e arquivos típicos que robôs de ataque enumeram automaticamente; saber a stack é o primeiro passo do atacante — e o seu para fechar as portas certas.",
                    "Mantenha framework e dependências atualizados (npm audit / pip-audit / composer audit / bundler-audit conforme a stack), desligue debug/docs em produção e confira os achados de rotas desta execução.",
                    0,
                    "1) Agente leu só o que qualquer visitante recebe (headers, nomes de cookie, HTML público). 2) As marcas de " + names + " estavam lá — o mesmo mapa que um robô usa para escolher as próximas sondas.",
                    "Confira as versões reais no servidor/projeto e rode a simulação de novo após atualizar.");
            for (String[] cve : StackFingerprint.cveHints(stackHits)) {
                verdicts.add("CVE/tecnologia: " + cve[0] + " (confiança declarada no achado)");
                add(r, Finding.Severity.ALTO, "Tecnologia com risco conhecido: " + cve[0],
                        "Correlação a partir do fingerprint público. Confiança média/baixa conforme o achado: banner pode mentir e pode haver backport — confirme a versão real no servidor.",
                        cve[1], cve[2], 15,
                        "1) Agente identificou a tecnologia/versão pelos sinais públicos. 2) Ela bate com um risco conhecido (" + cve[0] + "). Nenhum exploit foi tentado.",
                        "Confirme a versão no servidor, atualize e rode a simulação de novo.");
            }
        }
    }

    private void checkCve(ScanResult r, List<String> verdicts, String bannerLower,
                          String product, String[] versions, String cve,
                          String impact, String fix) {
        if (!bannerLower.contains(product)) return;
        for (String v : versions) {
            // Casa a versão exata (não prefixo: OpenSSL 1.0.1g não é 1.0.1).
            String pattern = v.endsWith(".")
                    ? Pattern.quote(product) + "[/ ]" + Pattern.quote(v) + "\\d"
                    : Pattern.quote(product) + "[/ ]" + Pattern.quote(v) + "(?![0-9a-z.])";
            if (Pattern.compile(pattern).matcher(bannerLower).find()) {
                verdicts.add("CVE: fingerprint sugere " + product + " " + v + " → " + cve
                        + " (confiança MÉDIA: banner pode mentir/backport)");
                add(r, Finding.Severity.ALTO,
                        "Versão com CVE conhecido: " + product + " " + v + " (" + cve + ")",
                        "Fingerprint público indica " + product + " " + v + ". Confiança média: o banner pode estar desatualizado ou a distribuição pode ter aplicado o patch sem mudar a versão (backport) — confirme no servidor.",
                        impact,
                        fix,
                        18,
                        "1) Agente leu o fingerprint público do servidor. 2) A versão anunciada (" + product + " " + v + ") bate com " + cve + ". Nenhum exploit foi tentado: a prova é a versão anunciada, a confirmação é no servidor.",
                        "Confira a versão real e os patches no servidor; depois de atualizar, rode a simulação de novo — o fingerprint não deve mais bater com o CVE.");
                return;
            }
        }
    }

    // ------------------------------------------------------------ TLS
    private void analyzeTls(String domain, Probe home, ScanResult r,
                            List<String> verdicts, Progress progress) {
        if (home.certNotAfter != null) {
            long days = (home.certNotAfter.getTime() - System.currentTimeMillis()) / 86400000L;
            r.facts.add("TLS — certificado até " + home.certNotAfter
                    + " (" + days + " dia(s)), emissor: " + home.certIssuer
                    + (home.cipher != null ? ", cifra: " + home.cipher : ""));
            if (days < 0) {
                add(r, Finding.Severity.CRITICO, "Certificado TLS vencido",
                        "O certificado venceu em " + home.certNotAfter + ".",
                        "Navegadores bloqueiam o site e usuários aprendem a clicar em \"continuar mesmo assim\" — terreno fértil para site falso.",
                        "Renove o certificado (Let's Encrypt/certbot ou provedor) e automatize a renovação.",
                        25,
                        "1) Agente abriu o HTTPS. 2) O certificado apresentado já venceu. Qualquer visitante recebe o alerta de site não confiável.",
                        "Abra https://" + domain + " sem alerta de certificado e rode a simulação de novo.");
            } else if (days <= 21) {
                add(r, Finding.Severity.MEDIO, "Certificado TLS perto de vencer",
                        "Vence em " + days + " dia(s) (" + home.certNotAfter + ").",
                        "Se vencer, o site cai para os visitantes e abre espaço para confusão com site falso.",
                        "Renove agora e automatize (certbot renew / painel do provedor).",
                        8,
                        "1) Agente leu o certificado do HTTPS. 2) Faltam só " + days + " dia(s) para vencer.",
                        "Rode a simulação após renovar: a validade deve saltar para meses.");
            }
        }
        // TLS antigo ainda aceito? Só handshake, sem enviar dado algum.
        step(progress, "🔎 Hipótese 4 — TLS fraco: protocolos antigos (1.0/1.1) ainda aceitos?");
        for (String proto : new String[]{"TLSv1", "TLSv1.1"}) {
            if (cancelled) return;
            if (tlsHandshake(domain, proto)) {
                verdicts.add("TLS antigo: CONFIRMADO — " + proto + " aceito no handshake");
                add(r, Finding.Severity.MEDIO, "Protocolo TLS antigo aceito (" + proto + ")",
                        "Handshake " + proto + " completou com " + domain + ":443 (nenhum dado enviado).",
                        proto + " tem falhas conhecidas e é reprovado por navegadores e auditorias (PCI DSS); facilita rebaixamento de conexão.",
                        "Desative TLS 1.0/1.1 no servidor, deixando só TLS 1.2 e 1.3.",
                        10,
                        "1) Agente ofereceu só " + proto + " no handshake. 2) O servidor aceitou. Um atacante pode forçar esse rebaixamento numa conexão real.",
                        "Rode a simulação de novo: " + proto + " não deve mais completar o handshake.");
                return; // um achado basta
            }
        }
        verdicts.add("TLS antigo: TLS 1.0/1.1 não completaram handshake (refutada ou inconclusiva no aparelho)");
    }

    private boolean tlsHandshake(String domain, String protocol) {
        SSLSocket socket = null;
        try {
            requests++;
            socket = (SSLSocket) SSLSocketFactory.getDefault().createSocket();
            socket.connect(new java.net.InetSocketAddress(domain, 443), TIMEOUT_MS);
            socket.setSoTimeout(TIMEOUT_MS);
            socket.setEnabledProtocols(new String[]{protocol});
            socket.startHandshake();
            return true;
        } catch (Exception e) {
            return false;
        } finally {
            if (socket != null) try { socket.close(); } catch (Exception ignored) {}
        }
    }

    // ------------------------------------------------------------ rotas expostas
    private void probeExposedRoutes(String domain, ScanResult r,
                                    List<String> verdicts, Progress progress) {
        // Linhas de base anti-falso-positivo (v0.6.0): duas rotas que
        // sabidamente não existem. Cada rota 200 é comparada pelos
        // METADADOS (tipo/tamanho/ETag do HEAD, corpo nunca lido) com
        // essa página genérica — catch-all/SPA/soft-404 não vira mais
        // achado falso, e exposição real continua confirmada mesmo em
        // site catch-all quando a resposta é distinta da genérica.
        List<RouteValidator.Meta> baselines = new ArrayList<>();
        String stamp = Long.toString(System.nanoTime(), 36);
        for (String suffix : new String[]{"a", "b"}) {
            Probe b = probe("https://" + domain
                    + "/dnsentinela-inexistente-" + stamp + suffix, "HEAD", false, false);
            if (b != null) {
                baselines.add(metaOf(b));
                r.facts.add("Linha de base anti-falso-positivo " + suffix
                        + " (rota inexistente) → " + metaOf(b).describe());
            }
            if (cancelled) return;
        }
        boolean catchAll = false;
        for (RouteValidator.Meta b : baselines) if (b.status == 200) catchAll = true;
        if (catchAll)
            verdicts.add("Site catch-all/soft-404 detectado (rota inexistente responde 200): cada rota 200 será validada pelos metadados antes de virar achado");

        // Enumeração ampla de superfície por stack (v0.5.0): rotas
        // típicas da(s) tecnologia(s) detectada(s) — ou conjunto amplo
        // se nada foi detectado. Prova mínima: só status, sem corpo.
        List<StackFingerprint.RouteSpec> routes = StackFingerprint.routesFor(stackHits);
        step(progress, "   enumerando " + routes.size() + " rota(s) típica(s) "
                + (stackHits.isEmpty() ? "(conjunto amplo multi-stack)" : "das stacks detectadas")
                + " — só status, sem baixar conteúdo, sem testar senha…");
        for (StackFingerprint.RouteSpec route : routes) {
            if (cancelled) return;
            if (route.path.equals("/.well-known/security.txt")) continue; // tratado abaixo
            step(progress, "   sondando " + route.path + " (" + route.stack + ")…");
            Probe p = probe("https://" + domain + route.path, "HEAD", false, false);
            if (p != null && p.status == 405)
                p = probe("https://" + domain + route.path, "GET", false, false);
            if (p == null) continue;
            r.facts.add("Rota " + route.path + " [" + route.stack + "] → HTTP " + p.status
                    + (p.location != null ? " → " + p.location : ""));
            RouteValidator.Result validation = p.status == 200
                    ? RouteValidator.classify(route.kind, route.path, metaOf(p), baselines)
                    : null;
            if (validation != null
                    && validation.verdict != RouteValidator.Verdict.CONFIRMED) {
                // 200 que não prova exposição: fato explicado, não achado.
                r.facts.add("Rota " + route.path + " respondeu 200, mas "
                        + (validation.verdict == RouteValidator.Verdict.FALSE_POSITIVE
                            ? "é FALSO POSITIVO provável" : "ficou INCONCLUSIVA")
                        + ": " + validation.reason);
                verdicts.add("Rota " + route.path + ": 200 "
                        + (validation.verdict == RouteValidator.Verdict.FALSE_POSITIVE
                            ? "descartado como falso positivo (catch-all/soft-404)"
                            : "inconclusivo — confira manualmente"));
            }
            if (p.status == 200 && validation != null
                    && validation.verdict == RouteValidator.Verdict.CONFIRMED) {
                switch (route.kind) {
                    case SENSITIVE:
                        verdicts.add("Exposição: CONFIRMADA — " + route.path + " responde 200 sem autenticação");
                        add(r, Finding.Severity.CRITICO,
                                "Arquivo sensível exposto: " + route.path,
                                "HEAD https://" + domain + route.path + " retornou HTTP 200 sem autenticação (" + route.label + ", stack " + route.stack + "). O conteúdo NÃO foi baixado (prova mínima, só metadados do HEAD). Validação anti-falso-positivo: " + validation.reason + ".",
                                route.label + " público pode entregar senhas de banco, chaves de API, dependências/versões e código-fonte para qualquer visitante — entrada direta, sem precisar de exploit.",
                                "Bloqueie o acesso web a esse caminho no servidor, tire o arquivo da pasta pública e ROTACIONE qualquer segredo que já esteve exposto.",
                                30,
                                "1) Agente pediu " + route.path + " como visitante anônimo, só o status (HEAD). 2) O servidor respondeu 200 (existe e está aberto). Parou na porta: nenhum conteúdo foi baixado. Um atacante baixaria.",
                                "Peça https://" + domain + route.path + " no navegador/terminal: deve dar 403/404. Rode a simulação de novo.");
                        break;
                    case DEBUG:
                        verdicts.add("Debug/health interno exposto: CONFIRMADO — " + route.path + " responde 200");
                        add(r, Finding.Severity.ALTO,
                                "Endpoint de debug/interno exposto: " + route.path,
                                "HEAD https://" + domain + route.path + " retornou HTTP 200 sem autenticação (" + route.label + ", stack " + route.stack + "). Corpo não lido. Validação anti-falso-positivo: " + validation.reason + ".",
                                "Endpoints de debug/internos vazam variáveis de ambiente, rotas, métricas e às vezes memória do processo — mapa completo para o próximo passo do ataque.",
                                "Desligue debug em produção ou restrinja " + route.path + " por IP/VPN/autenticação forte; exponha só um /health simples, se precisar.",
                                18,
                                "1) Agente enumerou rotas típicas da stack detectada. 2) " + route.path + " respondeu aberto (200) para visitante anônimo. Parou no status, sem ler o conteúdo.",
                                "Acesse " + route.path + " de fora da sua rede: deve dar 403/404 ou pedir autenticação. Rode a simulação de novo.");
                        break;
                    case PANEL:
                        verdicts.add("Painel exposto: CONFIRMADO — " + route.path + " responde 200 sem pedir autenticação nesta sondagem");
                        add(r, Finding.Severity.ALTO,
                                "Painel administrativo acessível: " + route.path,
                                "HEAD https://" + domain + route.path + " retornou HTTP 200 (sem redirecionar para login nesta sondagem; " + route.label + "). Nenhuma credencial foi testada. Validação anti-falso-positivo: " + validation.reason + ".",
                                route.label + " aberto para a internet é alvo permanente de força bruta e de falhas conhecidas do painel.",
                                "Restrinja o painel por IP/VPN ou coloque atrás de autenticação forte com 2FA; mantenha o painel atualizado.",
                                15,
                                "1) Agente pediu " + route.path + " como visitante anônimo. 2) O painel respondeu aberto (200). Nenhuma senha foi testada — a entrada demonstrada é a porta visível.",
                                "Acesse " + route.path + " de fora da sua rede: deve pedir autenticação forte ou nem responder. Rode a simulação de novo.");
                        break;
                    case DOCS:
                        verdicts.add("Documentação de API exposta: " + route.path + " responde 200");
                        add(r, Finding.Severity.MEDIO,
                                "Documentação/endpoint de API exposto: " + route.path,
                                "HEAD https://" + domain + route.path + " retornou HTTP 200 (" + route.label + "). Corpo não lido; nenhuma chamada de API foi feita. Validação anti-falso-positivo: " + validation.reason + ".",
                                "Swagger/OpenAPI/GraphQL públicos entregam o mapa completo da API (rotas, parâmetros, modelos) e encurtam o caminho para achar endpoint sem autenticação. GraphQL com introspecção ligada em produção agrava isso.",
                                "Se a API não é pública, desligue docs/introspecção em produção ou exija autenticação; se é pública, garanta que nenhum endpoint sensível apareça sem auth.",
                                8,
                                "1) Agente enumerou rotas típicas de API da stack. 2) " + route.path + " respondeu 200 para visitante anônimo. Nenhuma chamada foi executada.",
                                "Acesse " + route.path + " anonimamente após ajustar: deve dar 403/404 ou pedir login. Rode a simulação de novo.");
                        break;
                    default: // HEALTH
                        r.facts.add("Rota informativa aberta: " + route.path + " (" + route.label + ") — confira se não vaza versão/detalhe interno");
                        break;
                }
            } else if ((p.status == 401 || p.status == 403)
                    && (route.kind == StackFingerprint.Kind.PANEL
                        || route.kind == StackFingerprint.Kind.DEBUG)) {
                verdicts.add("Rota " + route.path + ": existe, mas responde " + p.status + " (protegida nesta sondagem)");
                add(r, Finding.Severity.BAIXO,
                        "Painel/debug existe e está protegido: " + route.path,
                        "HEAD " + route.path + " retornou HTTP " + p.status + " (" + route.label + ").",
                        "A rota está visível para a internet, mas exigiu autenticação/bloqueou nesta sondagem. Continua sendo alvo se a senha for fraca.",
                        "Mantenha senha forte + 2FA, limite tentativas de login e, se possível, restrinja por IP/VPN.",
                        3,
                        "1) Agente pediu " + route.path + " anonimamente. 2) O servidor barrou (" + p.status + "). A porta existe, mas está trancada nesta sondagem.",
                        "Confirme 2FA ativo e rode a simulação de novo após qualquer mudança.");
            }
        }

        // security.txt: boa prática (contato para reporte de falha).
        if (!cancelled) {
            Probe sec = probe("https://" + domain + "/.well-known/security.txt", "HEAD", false, false);
            if (sec != null && sec.status == 200
                    && RouteValidator.classify(StackFingerprint.Kind.SENSITIVE,
                            "/.well-known/security.txt", metaOf(sec), baselines).verdict
                            == RouteValidator.Verdict.CONFIRMED)
                r.facts.add("Boa prática: /.well-known/security.txt presente");
            else
                r.facts.add("Sem /.well-known/security.txt (opcional: canal para pesquisadores reportarem falhas)");
        }
    }

    // ------------------------------------------------------------ HTTP util
    private static class Probe {
        int status = -1;
        String finalUrl;
        String location;
        String body; // só página inicial, limitado
        final Map<String, String> headers = new LinkedHashMap<>();
        final List<String> cookies = new ArrayList<>();
        final List<String> redirects = new ArrayList<>();
        long contentLength = -1;
        String contentType;
        String etag;
        String lastModified;
        Date certNotAfter;
        String certIssuer;
        String cipher;
    }

    private RouteValidator.Meta metaOf(Probe p) {
        return new RouteValidator.Meta(p.status, p.contentType,
                p.contentLength, p.etag, p.lastModified);
    }

    private Probe probe(String url, String method, boolean followRedirects, boolean readBody) {
        if (cancelled || requests >= MAX_REQUESTS) return null;
        pause();
        String current = url;
        for (int hop = 0; hop <= 3; hop++) {
            HttpURLConnection conn = null;
            try {
                requests++;
                conn = (HttpURLConnection) new URL(current).openConnection();
                conn.setConnectTimeout(TIMEOUT_MS);
                conn.setReadTimeout(TIMEOUT_MS);
                conn.setInstanceFollowRedirects(false);
                conn.setRequestMethod(method);
                conn.setRequestProperty("User-Agent",
                        "DNSentinelaIA/0.6 (simulacao de ataque autorizado, prova segura)");
                Probe p = new Probe();
                p.status = conn.getResponseCode();
                p.finalUrl = current;
                p.location = conn.getHeaderField("Location");
                p.contentLength = conn.getContentLengthLong();
                p.contentType = conn.getContentType();
                p.etag = conn.getHeaderField("ETag");
                p.lastModified = conn.getHeaderField("Last-Modified");
                for (Map.Entry<String, List<String>> e : conn.getHeaderFields().entrySet()) {
                    if (e.getKey() == null || e.getValue() == null || e.getValue().isEmpty()) continue;
                    String key = e.getKey().toLowerCase(Locale.ROOT);
                    if (key.equals("set-cookie")) p.cookies.addAll(e.getValue());
                    else p.headers.put(key, e.getValue().get(0));
                }
                if (conn instanceof HttpsURLConnection) {
                    try {
                        HttpsURLConnection https = (HttpsURLConnection) conn;
                        p.cipher = https.getCipherSuite();
                        Certificate[] certs = https.getServerCertificates();
                        if (certs.length > 0 && certs[0] instanceof X509Certificate) {
                            X509Certificate x = (X509Certificate) certs[0];
                            p.certNotAfter = x.getNotAfter();
                            p.certIssuer = x.getIssuerX500Principal().getName();
                        }
                    } catch (Exception ignored) { /* TLS já validado pela conexão */ }
                }
                boolean redirect = p.status >= 300 && p.status < 400 && p.location != null;
                if (redirect && followRedirects && hop < 3) {
                    String next = new URL(new URL(current), p.location).toString();
                    p.redirects.add(current + " → " + p.location);
                    List<String> chain = new ArrayList<>(p.redirects);
                    conn.disconnect();
                    current = next;
                    Probe nextProbe = probe(current, method, followRedirects, readBody);
                    if (nextProbe == null) return p;
                    nextProbe.redirects.addAll(0, chain);
                    return nextProbe;
                }
                if (readBody && p.status >= 200 && p.status < 300) {
                    p.body = readLimited(conn.getInputStream(), 65536);
                }
                return p;
            } catch (Exception e) {
                return null;
            } finally {
                if (conn != null) conn.disconnect();
            }
        }
        return null;
    }

    private String readLimited(InputStream in, int maxBytes) {
        try {
            BufferedReader br = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            char[] buf = new char[4096];
            int n;
            while ((n = br.read(buf)) > 0 && sb.length() < maxBytes) sb.append(buf, 0, n);
            br.close();
            return sb.toString();
        } catch (Exception e) {
            return null;
        }
    }

    private void pause() {
        try { Thread.sleep(PAUSE_MS); } catch (InterruptedException e) { cancelled = true; }
    }

    private void step(Progress progress, String line) {
        if (progress != null) progress.onStep(line);
    }

    private void add(ScanResult r, Finding.Severity sev, String title, String detail,
                     String impact, String fix, int points, String attackPath, String retest) {
        r.findings.add(new Finding(sev, title, detail, impact, fix, points, attackPath, retest));
    }

    private String join(List<String> items, String sep) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(sep);
            sb.append(items.get(i));
        }
        return sb.toString();
    }
}
