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
            analyzeMixedContent(home, r, verdicts);
            analyzeSri(domain, home, r, verdicts);
            analyzeCors(domain, r, verdicts);
            analyzeHttpMethods(domain, r, verdicts);
            analyzeOpenRedirect(domain, r, verdicts);
            analyzeRobots(domain, r, verdicts);
            analyzeSitemap(domain, r, verdicts);
            analyzeSecurityTxt(domain, r, verdicts);
            analyzeChangePassword(domain, r, verdicts);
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
        // CSP presente mas fraca: unsafe-inline/eval/curinga em script
        // anulam a proteção anti-XSS (só leitura do header já recebido).
        CspPolicy.Result csp = CspPolicy.evaluate(h.get("content-security-policy"));
        if (csp.present && csp.weak()) {
            add(r, Finding.Severity.MEDIO, "CSP fraca (não bloqueia XSS)",
                    "Content-Security-Policy presente, mas com: " + join(csp.weaknesses, "; ") + ".",
                    "Se uma falha de XSS aparecer (campo refletido, comentário, integração), o script injetado executa no navegador da vítima com a sessão dela — a CSP que deveria barrar está liberando.",
                    "Remova 'unsafe-inline'/'unsafe-eval'/curinga de script-src; use nonce ou hash por script e lista fechada de origens. Teste em modo Report-Only antes de endurecer.",
                    8,
                    "1) Agente abriu https://" + domain + "/ e leu o header CSP. 2) A política libera justamente o que um XSS precisa (" + join(csp.weaknesses, "; ") + "). Nenhum payload foi enviado — a prova é a política declarada.",
                    "Rode a simulação de novo: a CSP endurecida não deve mais gerar este achado.");
        } else if (csp.present) {
            r.facts.add("CSP: presente e sem fraqueza óbvia em script-src/default-src");
        }
        // HSTS presente mas fraco: max-age curto/zero ou sem subdomínios.
        HstsPolicy.Result hsts = HstsPolicy.evaluate(h.get("strict-transport-security"));
        if (hsts.present && hsts.weak()) {
            add(r, hsts.disabled ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                    "HSTS fraco (rebaixamento p/ HTTP ainda possível)",
                    "Strict-Transport-Security presente, mas com: " + join(hsts.weaknesses, "; ") + ".",
                    "Quem controla a rede (Wi-Fi público, provedor) pode rebaixar a visita para HTTP quando a proteção expira ou não cobre o subdomínio, e ler/alterar o tráfego.",
                    "Use Strict-Transport-Security: max-age=31536000; includeSubDomains (preload só depois de validar todos os subdomínios em HTTPS).",
                    hsts.disabled ? 8 : 4,
                    "1) Agente abriu https://" + domain + "/ e leu o header HSTS. 2) A política declarada não segura o HTTPS (" + join(hsts.weaknesses, "; ") + "). Nenhuma interceptação foi feita — a prova é o header.",
                    "Rode a simulação de novo: o HSTS endurecido não deve mais gerar este achado.");
        } else if (hsts.present) {
            r.facts.add("HSTS: max-age=" + hsts.maxAge + "s com includeSubDomains");
        }
        // Anti-clickjacking presente mas fraco: ALLOWALL/ALLOW-FROM/
        // inválido ou frame-ancestors aberto deixam embutir a página.
        FramePolicy.Result frame = FramePolicy.evaluate(
                h.get("x-frame-options"), h.get("content-security-policy"));
        if (frame.present && frame.weak()) {
            add(r, frame.open ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                    "Anti-clickjacking fraco (página embutível por terceiros)",
                    "Proteção declarada, mas com: " + join(frame.weaknesses, "; ") + ".",
                    "Um site falso pode embutir sua página logada num iframe invisível e fazer a vítima clicar em botões reais (transferir, aprovar, excluir) sem perceber — clickjacking.",
                    "Use Content-Security-Policy: frame-ancestors 'self' (ou 'none') e X-Frame-Options: SAMEORIGIN como reserva p/ navegadores antigos.",
                    frame.open ? 8 : 4,
                    "1) Agente abriu https://" + domain + "/ e leu os headers. 2) A política declarada permite embutir a página (" + join(frame.weaknesses, "; ") + "). Nenhuma página foi embutida — a prova é o header.",
                    "Rode a simulação de novo: frame-ancestors 'self'/'none' não deve mais gerar este achado.");
        } else if (frame.present) {
            r.facts.add("Anti-clickjacking: frame-ancestors/X-Frame-Options restringindo quem embute");
        }
        // Referrer-Policy/nosniff presentes mas fracos ou inválidos:
        // unsafe-url vaza a URL completa (query com token) p/ qualquer
        // destino; valor inválido é ignorado pelo navegador.
        MiscHeaderPolicy.Result misc = MiscHeaderPolicy.evaluate(
                h.get("referrer-policy"), h.get("x-content-type-options"));
        if (misc.present && misc.weak()) {
            add(r, misc.leaksFullUrl ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                    "Referrer-Policy/nosniff fraco ou inválido",
                    "Proteção declarada, mas com: " + join(misc.weaknesses, "; ") + ".",
                    "Ao clicar num link externo, o navegador pode entregar a URL completa da página (inclusive token na query) ao site de destino; sem nosniff válido, conteúdo enviado por usuário pode ser farejado e executado como outro tipo.",
                    "Use Referrer-Policy: strict-origin-when-cross-origin e X-Content-Type-Options: nosniff (valor exato).",
                    misc.leaksFullUrl ? 8 : 4,
                    "1) Agente abriu https://" + domain + "/ e leu os headers. 2) A política declarada vaza ou é ignorada (" + join(misc.weaknesses, "; ") + "). Nenhum link foi clicado — a prova é o header.",
                    "Rode a simulação de novo: os headers corrigidos não devem mais gerar este achado.");
        } else if (misc.present) {
            r.facts.add("Referrer-Policy/nosniff: valores válidos e sem vazamento de URL completa");
        }
        // Permissions-Policy/COOP fracos: recurso sensível liberado p/
        // qualquer iframe embutido, ou janela acessível via opener.
        FeaturePolicy.Result feat = FeaturePolicy.evaluate(
                h.get("permissions-policy"), h.get("cross-origin-opener-policy"));
        if (feat.present && feat.weak()) {
            add(r, feat.openToAll ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                    "Permissions-Policy/COOP fraco (recurso sensível liberado)",
                    "Política declarada, mas com: " + join(feat.weaknesses, "; ") + ".",
                    "Um iframe de terceiro embutido na página (anúncio, widget, integração comprometida) pode pedir câmera/microfone/geolocalização/pagamento em nome do seu site; COOP unsafe-none deixa a página que abriu a sua manipular a janela (tabnabbing).",
                    "Restrinja com Permissions-Policy: camera=(), microphone=(), geolocation=(self), payment=(self) (só o que o site usa, só p/ você) e Cross-Origin-Opener-Policy: same-origin.",
                    feat.openToAll ? 8 : 4,
                    "1) Agente abriu https://" + domain + "/ e leu os headers. 2) A política declarada libera o recurso (" + join(feat.weaknesses, "; ") + "). Nenhum recurso foi pedido — a prova é o header.",
                    "Rode a simulação de novo: a política restrita não deve mais gerar este achado.");
        } else if (feat.present) {
            r.facts.add("Permissions-Policy/COOP: sem recurso sensível liberado p/ terceiros");
        }
        // CORP/COEP fracos: recurso embutível por qualquer origem ou
        // isolamento declarado com valor que o navegador ignora.
        CrossOriginPolicy.Result xo = CrossOriginPolicy.evaluate(
                h.get("cross-origin-resource-policy"),
                h.get("cross-origin-embedder-policy"));
        if (xo.present && xo.weak()) {
            add(r, xo.openToAll ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                    "CORP/COEP fraco (recurso embutível por terceiros)",
                    "Política declarada, mas com: " + join(xo.weaknesses, "; ") + ".",
                    "Qualquer site pode embutir/carregar este recurso sem bloqueio; se ele for sensível ou autenticado, facilita vazamento por embutimento e leitura cruzada. COEP inválido não isola nada.",
                    "Use Cross-Origin-Resource-Policy: same-origin (same-site só se subdomínios precisarem) e, se buscar isolamento, Cross-Origin-Embedder-Policy: require-corp com CORP nos recursos embutidos.",
                    xo.openToAll ? 8 : 4,
                    "1) Agente abriu https://" + domain + "/ e leu os headers. 2) A política declarada libera o recurso (" + join(xo.weaknesses, "; ") + "). Nenhum recurso foi embutido — a prova é o header.",
                    "Rode a simulação de novo: CORP same-origin/same-site não deve mais gerar este achado.");
        } else if (xo.present) {
            r.facts.add("CORP/COEP: recurso restrito à própria origem/site");
        }
        // Cache compartilhado com cookie: public/s-maxage + Set-Cookie
        // deixa CDN/proxy guardar página personalizada p/ outro visitante.
        CachePolicy.Result cache = CachePolicy.evaluate(
                h.get("cache-control"), !home.cookies.isEmpty());
        if (cache.present && cache.weak()) {
            add(r, cache.sharedWithCookie ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                    "Cache público em resposta com cookie",
                    "Política declarada, mas com: " + join(cache.weaknesses, "; ") + ".",
                    "Se a página é personalizada ou define sessão, o cache compartilhado pode servir a resposta de um visitante para outro — vazamento de dados e, no pior caso, sessão alheia.",
                    "Página com cookie/sessão: Cache-Control: private, no-store. Reserve public/s-maxage p/ conteúdo estático igual p/ todos, sem Set-Cookie.",
                    cache.sharedWithCookie ? 8 : 4,
                    "1) Agente abriu https://" + domain + "/ e leu os headers. 2) A resposta define cookie e declara cache compartilhado (" + join(cache.weaknesses, "; ") + "). Nenhuma página foi cacheada — a prova é o header.",
                    "Rode a simulação de novo: private/no-store (ou sem Set-Cookie no conteúdo público) não deve mais gerar este achado.");
        } else if (cache.present) {
            r.facts.add("Cache-Control: sem cache compartilhado em resposta com cookie");
        }
        // Headers legados perigosos: filtro anti-XSS antigo ligado
        // (abusável) e crossdomain.xml liberado p/ qualquer domínio.
        LegacyHeaderPolicy.Result legacy = LegacyHeaderPolicy.evaluate(
                h.get("x-xss-protection"),
                h.get("x-permitted-cross-domain-policies"));
        if (legacy.present && legacy.weak()) {
            add(r, legacy.open ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                    "Headers legados perigosos (X-XSS-Protection/cross-domain)",
                    "Política declarada, mas com: " + join(legacy.weaknesses, "; ") + ".",
                    "O filtro anti-XSS legado pode ser usado p/ desativar scripts de segurança da página e inferir conteúdo; cross-domain policies aberto deixa cliente legado de qualquer site ler respostas autenticadas.",
                    "Use X-XSS-Protection: 0 (CSP é a defesa anti-XSS atual) e X-Permitted-Cross-Domain-Policies: none (ou master-only se algum cliente legado ainda precisar).",
                    legacy.open ? 8 : 4,
                    "1) Agente abriu https://" + domain + "/ e leu os headers. 2) A política declarada mantém defesa legada abusável/aberta (" + join(legacy.weaknesses, "; ") + "). Nenhum cliente legado foi executado — a prova é o header.",
                    "Rode a simulação de novo: X-XSS-Protection: 0 e cross-domain none/master-only não devem gerar este achado.");
        } else if (legacy.present) {
            r.facts.add("Headers legados: filtro anti-XSS desligado e cross-domain restrito");
        }
        // CSP só em Report-Only: parece proteção, mas não bloqueia
        // script injetado nem embutimento (só observa/avisa).
        CspReportOnlyPolicy.Result reportOnly = CspReportOnlyPolicy.evaluate(
                h.get("content-security-policy"),
                h.get("content-security-policy-report-only"));
        if (reportOnly.present && reportOnly.weak()) {
            add(r, Finding.Severity.MEDIO,
                    "CSP só em modo relatório (não bloqueia nada)",
                    "Política declarada, mas com: " + join(reportOnly.weaknesses, "; ") + ".",
                    "Se uma falha de XSS ou clickjacking aparecer, ela executa/embute igual: o Report-Only foi feito p/ testar a política antes de endurecer, não p/ proteger em produção.",
                    "Promova a política testada p/ Content-Security-Policy (a que bloqueia); mantenha Report-Only só ao lado dela, encenando a próxima versão mais restrita.",
                    8,
                    "1) Agente abriu https://" + domain + "/ e leu os headers. 2) A única CSP presente é a de relatório (" + join(reportOnly.weaknesses, "; ") + "). Nenhum payload foi enviado — a prova é o header.",
                    "Rode a simulação de novo: com Content-Security-Policy bloqueando, este achado deve sumir.");
        } else if (reportOnly.present) {
            r.facts.add("CSP Report-Only: encenação ao lado da CSP que bloqueia");
        }
        // base-uri/form-action não herdam de default-src; sem elas (e
        // sem object-src 'none') a CSP fechada ainda deixa sequestrar
        // base, formulário e plugin.
        CspDirectivePolicy.Result directives =
                CspDirectivePolicy.evaluate(h.get("content-security-policy"));
        if (directives.present && directives.weak()) {
            add(r, Finding.Severity.BAIXO,
                    "CSP sem base-uri/form-action/object-src",
                    "Política declarada, mas com: " + join(directives.weaknesses, "; ") + ".",
                    "Com uma injeção de HTML, <base href> redireciona links/scripts relativos, formulário alterado manda credenciais p/ fora e <object> reabre vetor legado — mesmo com script-src fechado.",
                    "Acrescente à CSP: base-uri 'self'; form-action 'self'; object-src 'none' (ajuste 'self' só onde o site realmente precisar).",
                    4,
                    "1) Agente abriu https://" + domain + "/ e leu o header CSP. 2) As diretivas que não herdam de default-src estão ausentes/abertas (" + join(directives.weaknesses, "; ") + "). Nenhum payload foi enviado — a prova é a política declarada.",
                    "Rode a simulação de novo: com as três diretivas declaradas, este achado deve sumir.");
        } else if (directives.present) {
            r.facts.add("CSP: base-uri, form-action e object-src declarados");
        }
        // Timing-Allow-Origin: * libera qualquer site a medir tempos
        // detalhados do recurso (canal lateral), sem ler conteúdo.
        TimingPolicy.Result timing =
                TimingPolicy.evaluate(h.get("timing-allow-origin"));
        if (timing.present && timing.weak()) {
            add(r, Finding.Severity.BAIXO,
                    "Timing-Allow-Origin aberto (tempos detalhados p/ qualquer site)",
                    "Política declarada, mas com: " + join(timing.weaknesses, "; ") + ".",
                    "Um site qualquer pode embutir este recurso e ler DNS/conexão/TLS/primeiro byte, inferindo se ele existe, se veio do cache e o tamanho aproximado da resposta — canal lateral p/ mapear comportamento, mesmo sem ler o conteúdo.",
                    "Remova o header se ninguém precisa medir; se CDN/monitoração própria precisar, liste só as origens dela: Timing-Allow-Origin: https://monitor.seudominio (nunca *).",
                    4,
                    "1) Agente abriu https://" + domain + "/ e leu os headers. 2) A política declarada libera os tempos detalhados (" + join(timing.weaknesses, "; ") + "). Nenhuma medição foi feita — a prova é o header.",
                    "Rode a simulação de novo: sem o header, ou com lista fechada de origens, este achado deve sumir.");
        } else if (timing.present) {
            r.facts.add("Timing-Allow-Origin: restrito a origens nomeadas");
        }
        // Alt-Svc: alternativa sem TLS ou host externo anunciados a
        // partir da origem HTTPS (rebaixamento/direcionamento).
        AltSvcPolicy.Result altSvc =
                AltSvcPolicy.evaluate(h.get("alt-svc"), domain);
        if (altSvc.present && altSvc.weak()) {
            add(r, Finding.Severity.BAIXO,
                    "Alt-Svc anuncia alternativa fraca ou externa",
                    "Política declarada, mas com: " + join(altSvc.weaknesses, "; ") + ".",
                    "O navegador é instruído a buscar o mesmo conteúdo em outro protocolo/host: alternativa sem TLS abre rebaixamento p/ tráfego em claro e host externo esquecido (CDN antiga) pode passar a responder pelo seu domínio.",
                    "Anuncie só o que você controla na mesma origem (ex.: Alt-Svc: h3=\":443\"); remova h2c e hosts externos que não forem CDN sua atual.",
                    4,
                    "1) Agente abriu https://" + domain + "/ e leu os headers. 2) O Alt-Svc declarado anuncia alternativa fraca/externa (" + join(altSvc.weaknesses, "; ") + "). Nenhuma conexão foi feita à alternativa — a prova é o header.",
                    "Rode a simulação de novo: sem h2c nem host externo no Alt-Svc, este achado deve sumir.");
        } else if (altSvc.present) {
            r.facts.add("Alt-Svc: alternativa na mesma origem (ex.: HTTP/3)");
        }
        // Report-To/Reporting-Endpoints: relatórios do navegador
        // (URL/IP/user-agent do visitante) p/ http ou host externo.
        ReportingPolicy.Result reporting = ReportingPolicy.evaluate(
                h.get("report-to"), h.get("reporting-endpoints"), domain);
        if (reporting.present && reporting.weak()) {
            add(r, Finding.Severity.BAIXO,
                    "Relatórios do navegador p/ endpoint fraco ou externo",
                    "Política declarada, mas com: " + join(reporting.weaknesses, "; ") + ".",
                    "O navegador envia relatórios (CSP/NEL) com URL da página, IP e user-agent dos visitantes ao endpoint declarado: em http eles trafegam em claro e host externo esquecido continua recebendo esses dados.",
                    "Aponte os relatórios só p/ coletor seu em https (ex.: Reporting-Endpoints: default=\"https://monitor.seudominio/report\") ou remova os headers se ninguém lê os relatórios.",
                    4,
                    "1) Agente abriu https://" + domain + "/ e leu os headers. 2) O endpoint declarado é fraco/externo (" + join(reporting.weaknesses, "; ") + "). Nenhum relatório foi enviado nem endpoint acessado — a prova é o header.",
                    "Rode a simulação de novo: com endpoint https no seu domínio, ou sem os headers, este achado deve sumir.");
        } else if (reporting.present) {
            r.facts.add("Relatórios do navegador: endpoint https no próprio domínio");
        }
        // NEL: política de relatório de erro de rede pendurada
        // (grupo indefinido), sem retenção ou amostrando tudo.
        NelPolicy.Result nel = NelPolicy.evaluate(h.get("nel"),
                h.get("report-to"), h.get("reporting-endpoints"));
        if (nel.present && nel.weak()) {
            add(r, Finding.Severity.BAIXO,
                    "NEL (relatório de erro de rede) pendurado ou excessivo",
                    "Política declarada, mas com: " + join(nel.weaknesses, "; ") + ".",
                    "Ou ninguém recebe os erros de rede que você queria monitorar (grupo indefinido/sem retenção), ou o coletor recebe a trilha completa de navegação dos visitantes (success_fraction=1) — monitoração que não monitora, ou que coleta demais.",
                    "Defina o grupo em Reporting-Endpoints com o mesmo nome do report_to, max_age de dias/semanas e success_fraction pequeno (ex.: 0.01); ou remova o NEL se ninguém lê os relatórios.",
                    4,
                    "1) Agente abriu https://" + domain + "/ e leu os headers. 2) O NEL declarado está pendurado/excessivo (" + join(nel.weaknesses, "; ") + "). Nenhum relatório foi enviado — a prova é o header.",
                    "Rode a simulação de novo: com grupo definido, max_age e amostragem, este achado deve sumir.");
        } else if (nel.present) {
            r.facts.add("NEL: grupo definido, com retenção e amostragem");
        }
        // Server-Timing: quebra de tempos do backend (e desc= com
        // host interno) publicada p/ qualquer visitante.
        ServerTimingPolicy.Result serverTiming =
                ServerTimingPolicy.evaluate(h.get("server-timing"));
        if (serverTiming.present && serverTiming.weak()) {
            add(r, serverTiming.severe
                            ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                    "Server-Timing expõe o backend",
                    "Header declarado, mas com: "
                            + join(serverTiming.weaknesses, "; ") + ".",
                    "Qualquer visitante recebe o mapa de etapas internas (banco/cache/auth/upstream) e o tempo de cada uma: dá p/ inferir arquitetura, achar o gargalo e mirar abuso de aplicação onde dói, sem nenhuma sonda.",
                    "Remova o Server-Timing em produção, ou publique só uma métrica genérica de total; nunca desc= com hostname/IP interno.",
                    serverTiming.severe ? 8 : 4,
                    "1) Agente abriu https://" + domain + "/ e leu os headers. 2) O Server-Timing declarado expõe o backend (" + join(serverTiming.weaknesses, "; ") + "). Nenhuma medição foi feita — a prova é o header.",
                    "Rode a simulação de novo: sem métricas internas no Server-Timing, este achado deve sumir.");
        } else if (serverTiming.present) {
            r.facts.add("Server-Timing: só métrica genérica, sem backend exposto");
        }
        // Link: preload/prerender de código externo ou em http a
        // partir da página https (cadeia de suprimento/misto).
        LinkHeaderPolicy.Result link =
                LinkHeaderPolicy.evaluate(h.get("link"), domain);
        if (link.present && link.weak()) {
            add(r, link.severe
                            ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                    "Header Link busca recurso fraco ou externo",
                    "Header declarado, mas com: "
                            + join(link.weaknesses, "; ") + ".",
                    "O navegador é mandado buscar código/recurso antes da hora: em http ele pode ser interceptado e alterado na rede, de host externo quem compromete aquele host executa script na sua origem, e prerender externo contata terceiro sem o visitante clicar.",
                    "Preload só dos seus arquivos em https na própria origem; código de CDN só com integridade (SRI) e fornecedor atual; remova prerender/prefetch externo que ninguém usa.",
                    link.severe ? 8 : 4,
                    "1) Agente abriu https://" + domain + "/ e leu os headers. 2) O Link declarado manda buscar recurso fraco/externo (" + join(link.weaknesses, "; ") + "). Nenhum recurso foi buscado — a prova é o header.",
                    "Rode a simulação de novo: sem Link em http nem código externo, este achado deve sumir.");
        } else if (link.present) {
            r.facts.add("Header Link: só recursos próprios em https");
        }
        // HPKP/Expect-CT: headers removidos/descontinuados; pin
        // errado tranca o visitante fora pelo max-age inteiro.
        DeprecatedPinPolicy.Result pins = DeprecatedPinPolicy.evaluate(
                h.get("public-key-pins"),
                h.get("public-key-pins-report-only"),
                h.get("expect-ct"));
        if (pins.present && pins.weak()) {
            add(r, pins.severe
                            ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                    "Headers de pinagem obsoletos (HPKP/Expect-CT)",
                    "Header declarado, mas com: "
                            + join(pins.weaknesses, "; ") + ".",
                    "HPKP foi removido dos navegadores justamente porque pin errado ou troca de chave sem backup bloqueava o site p/ o visitante pelo prazo inteiro do max-age, sem como desfazer; Expect-CT não acrescenta nada hoje. Manter os dois é risco sem proteção.",
                    "Remova Public-Key-Pins, Public-Key-Pins-Report-Only e Expect-CT do servidor; a defesa atual é HSTS + CAA no DNS + monitoração de Certificate Transparency.",
                    pins.severe ? 8 : 4,
                    "1) Agente abriu https://" + domain + "/ e leu os headers. 2) Os headers obsoletos declarados são (" + join(pins.weaknesses, "; ") + "). Nenhum pin foi testado nem relatório enviado — a prova é o header.",
                    "Rode a simulação de novo: sem HPKP/Expect-CT, este achado deve sumir.");
        }
        // Accept-CH/Critical-CH: hints de alta entropia são material
        // de fingerprinting; Critical-CH força entregar na repetição.
        ClientHintsPolicy.Result hints = ClientHintsPolicy.evaluate(
                h.get("accept-ch"), h.get("critical-ch"));
        if (hints.present && hints.weak()) {
            add(r, hints.severe
                            ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                    "Client Hints de alta entropia (fingerprinting)",
                    "Header declarado, mas com: "
                            + join(hints.weaknesses, "; ") + ".",
                    "Modelo do aparelho, versão exata do sistema, memória, rede e tela combinados identificam o visitante mesmo sem cookie e mesmo após limpar dados — coleta que a LGPD cobra justificar e que um fornecedor de analytics embutido também recebe se delegada.",
                    "Peça só o hint que o site realmente usa (ex.: Sec-CH-UA-Platform p/ download certo); remova Critical-CH e o pacote de alta entropia do Accept-CH.",
                    hints.severe ? 8 : 4,
                    "1) Agente abriu https://" + domain + "/ e leu os headers. 2) O Accept-CH/Critical-CH declarado pede (" + join(hints.weaknesses, "; ") + "). Nenhum hint foi enviado — a prova é o header.",
                    "Rode a simulação de novo: sem hints de alta entropia nem Critical-CH, este achado deve sumir.");
        } else if (hints.present) {
            r.facts.add("Client Hints: só hints de baixa entropia pedidos");
        }
        // Refresh: salto automático sem clique; p/ fora/http é
        // phishing com o domínio oficial ou rebaixamento.
        RefreshPolicy.Result refresh = RefreshPolicy.evaluate(
                h.get("refresh"), domain);
        if (refresh.present && refresh.weak()) {
            add(r, refresh.severe
                            ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                    "Header Refresh salta p/ destino fraco/externo",
                    "Header declarado, mas com: "
                            + join(refresh.weaknesses, "; ") + ".",
                    "O Refresh tira o visitante da página sozinho, sem clique: destino externo empresta a credibilidade do domínio oficial p/ phishing, http:// expõe a sessão em texto claro e segredo na query vaza p/ histórico e logs.",
                    "Troque o Refresh por redirect HTTP 302/303 no servidor p/ destino https no próprio domínio; se o destino externo for legítimo (IdP/pagamento), documente e mantenha o salto explícito.",
                    refresh.severe ? 8 : 4,
                    "1) Agente abriu https://" + domain + "/ e leu os headers. 2) O Refresh declarado é (" + join(refresh.weaknesses, "; ") + "). Nenhum destino foi acessado nem salto seguido — a prova é o header.",
                    "Rode a simulação de novo: sem Refresh p/ fora/http, este achado deve sumir.");
        } else if (refresh.present) {
            r.facts.add("Refresh: só recarrega a página ou salta p/ https no próprio domínio");
        }
        // Origin-Agent-Cluster: ?0 abre mão do isolamento por
        // origem e compartilha processo com subdomínios irmãos.
        OriginClusterPolicy.Result cluster = OriginClusterPolicy.evaluate(
                h.get("origin-agent-cluster"));
        if (cluster.present && cluster.weak()) {
            add(r, Finding.Severity.BAIXO,
                    "Origin-Agent-Cluster sem isolamento por origem",
                    "Header declarado, mas com: "
                            + join(cluster.weaknesses, "; ") + ".",
                    "Sem isolamento por origem, um subdomínio irmão comprometido (blog, staging esquecido) compartilha agent cluster/processo com o site principal, ampliando o alcance de um XSS ou vazamento por canal lateral.",
                    "Publique Origin-Agent-Cluster: ?1 em todas as respostas do origem (e garanta que nenhum subdomínio precise compartilhar agentes síncronos com ele) ou remova o header inválido.",
                    4,
                    "1) Agente abriu https://" + domain + "/ e leu os headers. 2) O Origin-Agent-Cluster declarado é (" + join(cluster.weaknesses, "; ") + "). Nenhuma sonda nova — a prova é o header.",
                    "Rode a simulação de novo: com ?1 (ou sem o header inválido), este achado deve sumir.");
        } else if (cluster.isolated) {
            r.facts.add("Origin-Agent-Cluster: ?1 (isolamento por origem pedido)");
        }
    }

    private void analyzeCookies(Probe home, ScanResult r) {
        for (String setCookie : home.cookies) {
            // Só nome + atributos: o VALOR do cookie nunca entra no relatório.
            CookiePolicy.Result cookie = CookiePolicy.evaluate(setCookie);
            String name = cookie.name;
            List<String> weak = cookie.weaknesses;
            if (!weak.isEmpty()) {
                boolean sessionLike = name.toLowerCase(Locale.ROOT).matches(".*(sess|auth|token|login).*");
                add(r, (sessionLike || cookie.severe) ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                        "Cookie com flags fracas: " + name,
                        "Cookie \"" + name + "\" (" + join(weak, "; ") + "). Valor não coletado.",
                        "Sem Secure o cookie pode vazar em HTTP; sem HttpOnly um XSS lê a sessão; SameSite=None/ausente facilita CSRF; prefixo __Host-/__Secure- inválido é descartado pelo navegador.",
                        "Defina o cookie com Secure; HttpOnly; SameSite=Lax (ou Strict) no servidor/aplicação; SameSite=None só com Secure e necessidade cross-site real.",
                        sessionLike ? 10 : (cookie.severe ? 8 : 4),
                        "1) Agente abriu a página inicial. 2) O servidor entregou o cookie \"" + name + "\" com flags fracas (" + join(weak, ", ") + "). O valor não foi lido nem guardado.",
                        "Rode a simulação de novo após ajustar as flags do cookie \"" + name + "\".");
            }
        }
    }


    private void analyzeMixedContent(Probe home, ScanResult r, List<String> verdicts) {
        MixedContentPolicy.Result mixed = MixedContentPolicy.evaluate(home.body);
        if (!mixed.weak()) {
            verdicts.add("Conteúdo misto: nenhum recurso http:// na página inicial HTTPS — hipótese refutada");
            return;
        }
        String evidence = (mixed.active.isEmpty() ? "" : "ativo: " + join(mixed.active, "; "))
                + (mixed.passive.isEmpty() ? "" : (mixed.active.isEmpty() ? "" : " | ")
                + "passivo: " + join(mixed.passive, "; "));
        verdicts.add("Conteúdo misto: CONFIRMADO na página inicial (" + evidence + ")");
        add(r, mixed.severe() ? Finding.Severity.ALTO : Finding.Severity.MEDIO,
                "Conteúdo misto (http:// dentro da página HTTPS)",
                "A página inicial HTTPS referencia recurso sem criptografia — " + evidence
                        + ". Evidência só com tag e host; nenhum recurso foi buscado.",
                mixed.severe()
                        ? "Script/iframe/formulário em http:// pode ser alterado por quem controla a rede do visitante: script alterado roda na origem segura e formulário envia dados em texto puro, apesar do cadeado."
                        : "Imagem/vídeo/áudio em http:// vaza a visita e pode ser trocado em trânsito, enfraquecendo a confiança da página HTTPS.",
                "Troque toda referência http:// por https:// (ou caminho relativo) e adicione upgrade-insecure-requests ao CSP como rede de segurança; confira também templates e conteúdo cadastrado.",
                mixed.severe() ? 12 : 6,
                "1) Agente abriu a página inicial HTTPS como visitante. 2) No HTML público achou recurso carregado/enviado por http:// (" + evidence + "). Parou na evidência, sem buscar o recurso nem enviar formulário.",
                "Abra a página, confira no código-fonte que não resta src/action http:// e rode a simulação de novo — o achado deve sumir da comparação antes/depois.");
    }

    private void analyzeSri(String domain, Probe home, ScanResult r, List<String> verdicts) {
        SriPolicy.Result sri = SriPolicy.evaluate(home.body, domain);
        if (!sri.weak()) {
            verdicts.add("SRI: nenhum script/CSS externo sem integrity válido na página inicial — hipótese refutada");
            return;
        }
        String evidence = (sri.scripts.isEmpty() ? "" : "script: " + join(sri.scripts, "; "))
                + (sri.styles.isEmpty() ? "" : (sri.scripts.isEmpty() ? "" : " | ")
                + "CSS: " + join(sri.styles, "; "));
        verdicts.add("SRI: CONFIRMADO código externo sem integrity válido (" + evidence + ")");
        add(r, sri.severe() ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                "Código externo sem SRI (integrity)",
                "A página inicial carrega código de outro host sem hash de integridade válido — " + evidence
                        + ". Evidência só com tag e host; nenhum recurso foi buscado.",
                "Se a CDN/fornecedor for comprometido, o arquivo trocado executa na origem do seu site, na sessão logada do visitante — a porta é a confiança cega no terceiro.",
                "Adicione integrity=\"sha384-…\" + crossorigin=\"anonymous\" a cada script/CSS externo (hash publicado pelo fornecedor) ou hospede o arquivo no próprio domínio com versionamento.",
                sri.severe() ? 8 : 4,
                "1) Agente abriu a página inicial como visitante. 2) No HTML público achou código de outro host sem integrity válido (" + evidence + "). Parou na evidência, sem baixar o arquivo.",
                "Confira no código-fonte o integrity de cada script/CSS externo e rode a simulação de novo — o achado deve sumir da comparação antes/depois.");
    }

    // ------------------------------------------------------------ CORS
    private void analyzeCors(String domain, ScanResult r, List<String> verdicts) {
        // Uma única sonda com Origin externo de teste (.example não existe):
        // lê só os headers CORS da resposta, sem credencial e sem corpo.
        String testOrigin = "https://origem-teste.dnsentinela.example";
        Probe p = probe("https://" + domain + "/", "HEAD", false, false, testOrigin);
        if (p == null) {
            verdicts.add("CORS: INCONCLUSIVO (sonda com Origin externo sem resposta)");
            return;
        }
        String acao = p.headers.get("access-control-allow-origin");
        String acac = p.headers.get("access-control-allow-credentials");
        CorsPolicy.Verdict v = CorsPolicy.evaluate(testOrigin, acao, acac);
        switch (v) {
            case REFLETIDO_COM_CREDENCIAIS:
                verdicts.add("CORS: CONFIRMADO — reflete qualquer Origin e libera credenciais");
                add(r, Finding.Severity.ALTO, "CORS reflete qualquer origem com credenciais",
                        "Sonda com Origin " + testOrigin + " recebeu Access-Control-Allow-Origin refletindo essa origem e Access-Control-Allow-Credentials: true.",
                        "Qualquer site aberto no navegador da vítima pode ler respostas autenticadas (com cookie de sessão) da sua aplicação — vazamento de dados da conta sem a vítima perceber.",
                        "Restrinja o CORS a uma lista fechada das suas origens reais; nunca reflita o Origin recebido junto de Allow-Credentials: true.",
                        15,
                        "1) Agente pediu a página inicial fingindo ser um site externo (" + testOrigin + "). 2) O servidor respondeu confiando nessa origem desconhecida E liberando credenciais. Nenhuma credencial foi enviada — a prova é a declaração de confiança.",
                        "Rode a simulação de novo: a sonda com Origin externo não deve mais ser refletida.");
                break;
            case REFLETIDO_SEM_CREDENCIAIS:
                verdicts.add("CORS: CONFIRMADO — reflete qualquer Origin (sem credenciais)");
                add(r, Finding.Severity.MEDIO, "CORS reflete qualquer origem",
                        "Sonda com Origin " + testOrigin + " recebeu Access-Control-Allow-Origin refletindo essa origem (sem Allow-Credentials).",
                        "Qualquer site pode ler as respostas da aplicação no navegador do visitante; se alguma rota usa token no header ou dado sensível sem cookie, ela fica legível por terceiros.",
                        "Restrinja o CORS a uma lista fechada das suas origens reais em vez de refletir o Origin recebido.",
                        8,
                        "1) Agente pediu a página inicial fingindo ser um site externo (" + testOrigin + "). 2) O servidor declarou confiar nessa origem desconhecida. Nenhum corpo foi lido.",
                        "Rode a simulação de novo: a sonda com Origin externo não deve mais ser refletida.");
                break;
            case CURINGA_COM_CREDENCIAIS:
                verdicts.add("CORS: curinga (*) com credenciais — configuração contraditória");
                add(r, Finding.Severity.BAIXO, "CORS curinga com credenciais",
                        "Resposta traz Access-Control-Allow-Origin: * junto de Access-Control-Allow-Credentials: true.",
                        "O navegador bloqueia leitura credenciada com curinga, mas a combinação revela intenção permissiva e quebra clientes legítimos — sinal de configuração copiada sem revisão.",
                        "Troque o curinga pela lista fechada das suas origens se precisa de credenciais; ou remova Allow-Credentials se o conteúdo é público.",
                        4,
                        "1) Agente pediu a página inicial com Origin externo de teste. 2) O servidor liberou todas as origens e credenciais ao mesmo tempo.",
                        "Rode a simulação de novo após corrigir a política CORS.");
                break;
            case CURINGA_PUBLICO:
                verdicts.add("CORS: curinga (*) sem credenciais — conteúdo legível por qualquer site (ok se público)");
                r.facts.add("CORS: Access-Control-Allow-Origin: * (sem credenciais)");
                break;
            default:
                verdicts.add("CORS: origem externa de teste não liberada — hipótese refutada");
                r.facts.add("CORS: Origin externo não refletido"
                        + (acao != null ? " (Allow-Origin: " + acao + ")" : " (sem header CORS)"));
        }
        // Private Network Access: opt-in p/ site público alcançar alvo
        // em rede privada/local pelo navegador (só leitura do header).
        boolean externalAllowed = v == CorsPolicy.Verdict.REFLETIDO_COM_CREDENCIAIS
                || v == CorsPolicy.Verdict.REFLETIDO_SEM_CREDENCIAIS
                || v == CorsPolicy.Verdict.CURINGA_COM_CREDENCIAIS
                || v == CorsPolicy.Verdict.CURINGA_PUBLICO;
        PrivateNetworkPolicy.Result pna = PrivateNetworkPolicy.evaluate(
                p.headers.get("access-control-allow-private-network"), externalAllowed);
        if (pna.present && pna.weak()) {
            verdicts.add(pna.exposedToExternal
                    ? "Rede privada: CONFIRMADO — PNA liberado p/ origem externa (ponte p/ rede local)"
                    : "Rede privada: PNA declarado — conferir necessidade");
            add(r, pna.exposedToExternal ? Finding.Severity.ALTO : Finding.Severity.BAIXO,
                    "Acesso à rede privada liberado (Private Network Access)",
                    "Sonda com Origin " + testOrigin + " recebeu: " + join(pna.weaknesses, "; ") + ".",
                    "Um site público aberto no navegador de alguém da rede pode alcançar este alvo interno/homologação, contornando o perímetro — leitura e ações dependem do CORS e da autenticação.",
                    "Remova Access-Control-Allow-Private-Network: true se o acesso a partir de site público não for requisito; se for, restrinja o CORS a origens fechadas e exija autenticação forte.",
                    pna.exposedToExternal ? 12 : 4,
                    "1) Agente pediu a página inicial fingindo ser um site externo (" + testOrigin + "). 2) O servidor declarou aceitar acesso de rede pública p/ rede privada. Nenhuma requisição p/ rede local foi feita — a prova é o header.",
                    "Rode a simulação de novo: sem o header (ou com CORS fechado) este achado deve sumir ou cair p/ conferência.");
        }
        // Vary: Origin: CORS que depende da origem sem declarar Vary
        // deixa cache compartilhado entregar a resposta de uma
        // origem p/ outra (envenenamento de cache).
        boolean originSpecific = v == CorsPolicy.Verdict.REFLETIDO_COM_CREDENCIAIS
                || v == CorsPolicy.Verdict.REFLETIDO_SEM_CREDENCIAIS;
        VaryPolicy.Result vary = VaryPolicy.evaluate(p.headers.get("vary"), originSpecific);
        if (vary.weak()) {
            boolean withCredentials = v == CorsPolicy.Verdict.REFLETIDO_COM_CREDENCIAIS;
            verdicts.add("Cache/CORS: CONFIRMADO — CORS específico sem Vary: Origin");
            add(r, withCredentials ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                    "CORS específico sem Vary: Origin (cache pode misturar origens)",
                    "Sonda com Origin " + testOrigin + " recebeu: " + join(vary.weaknesses, "; ") + ".",
                    "Uma CDN/proxy compartilhado pode guardar a resposta gerada p/ uma origem e servi-la p/ outra: libera quem não devia ou quebra o cliente legítimo, sem o servidor perceber.",
                    "Adicione Vary: Origin em toda resposta cujo Access-Control-Allow-Origin depende do Origin recebido (frameworks CORS costumam ter opção própria p/ isso).",
                    withCredentials ? 8 : 4,
                    "1) Agente pediu a página inicial fingindo ser um site externo (" + testOrigin + "). 2) O servidor respondeu p/ aquela origem específica sem avisar o cache que a resposta varia por origem. Nenhum cache foi envenenado — a prova é o header ausente.",
                    "Rode a simulação de novo: com Vary: Origin este achado deve sumir.");
        } else if (originSpecific) {
            r.facts.add("Vary: Origin presente na resposta CORS específica");
        }
    }

    // ------------------------------------------------------------ métodos HTTP
    private void analyzeHttpMethods(String domain, ScanResult r, List<String> verdicts) {
        // Uma única sonda OPTIONS: lê só o header Allow/Public. Nenhum
        // método perigoso é enviado — a prova é o anúncio do servidor.
        Probe p = probe("https://" + domain + "/", "OPTIONS", false, false);
        if (p == null) {
            verdicts.add("Métodos HTTP: INCONCLUSIVO (OPTIONS sem resposta)");
            return;
        }
        HttpMethods.Result m = HttpMethods.evaluate(
                p.headers.get("allow"), p.headers.get("public"));
        if (!m.announced()) {
            verdicts.add("Métodos HTTP: servidor não anuncia Allow no OPTIONS — inconclusivo, sem achado");
            r.facts.add("Métodos HTTP: OPTIONS → HTTP " + p.status + " (sem header Allow)");
            return;
        }
        r.facts.add("Métodos HTTP anunciados (OPTIONS /): " + join(m.methods, ", "));
        if (m.connect) {
            verdicts.add("Métodos HTTP: CONFIRMADO — CONNECT anunciado (risco de proxy aberto)");
            add(r, Finding.Severity.ALTO, "Método CONNECT anunciado (proxy aberto?)",
                    "OPTIONS https://" + domain + "/ anunciou Allow: " + join(m.methods, ", ") + ".",
                    "CONNECT é método de proxy: se aceito de verdade, terceiros usam seu servidor como túnel p/ atacar outros alvos com o seu IP.",
                    "Desative CONNECT no servidor/proxy reverso; site comum só precisa de GET/HEAD/POST (e OPTIONS p/ CORS).",
                    12,
                    "1) Agente perguntou via OPTIONS quais métodos a raiz aceita. 2) O servidor anunciou CONNECT. O método não foi executado — a prova é o anúncio.",
                    "Rode a simulação de novo: CONNECT não deve mais aparecer no Allow.");
        }
        if (m.trace) {
            verdicts.add("Métodos HTTP: CONFIRMADO — TRACE/TRACK anunciado (XST)");
            add(r, Finding.Severity.MEDIO, "Método TRACE habilitado (XST)",
                    "OPTIONS https://" + domain + "/ anunciou Allow: " + join(m.methods, ", ") + ".",
                    "TRACE ecoa a requisição (inclusive headers) de volta; combinado a XSS em cliente antigo, vaza cookie mesmo com HttpOnly. Nenhum site precisa dele.",
                    "Desative TRACE/TRACK (Apache: TraceEnable Off; nginx/IIS: bloquear o método) e confirme no OPTIONS.",
                    8,
                    "1) Agente perguntou via OPTIONS quais métodos a raiz aceita. 2) O servidor anunciou TRACE. O método não foi executado — a prova é o anúncio.",
                    "Rode a simulação de novo: TRACE não deve mais aparecer no Allow.");
        }
        if (!m.writeMethods.isEmpty()) {
            verdicts.add("Métodos HTTP: escrita anunciada na raiz (" + join(m.writeMethods, ", ")
                    + ") — conferir se exige autenticação");
            add(r, Finding.Severity.BAIXO, "Métodos de escrita anunciados na raiz: "
                            + join(m.writeMethods, ", "),
                    "OPTIONS https://" + domain + "/ anunciou Allow: " + join(m.methods, ", ") + ".",
                    "PUT/DELETE/PATCH na raiz podem ser API legítima — mas se aceitos sem login, viram upload/remoção de arquivo p/ qualquer visitante.",
                    "Confira se essas rotas exigem autenticação e autorização; se a raiz é só site, restrinja os métodos a GET/HEAD/POST/OPTIONS.",
                    4,
                    "1) Agente perguntou via OPTIONS quais métodos a raiz aceita. 2) O servidor anunciou escrita (" + join(m.writeMethods, ", ") + "). Nenhuma escrita foi tentada.",
                    "Rode a simulação de novo após restringir os métodos ou confirmar a autenticação dessas rotas.");
        }
        if (!m.connect && !m.trace && m.writeMethods.isEmpty())
            verdicts.add("Métodos HTTP: só métodos comuns anunciados (" + join(m.methods, ", ")
                    + ") — hipótese refutada");
    }

    // ------------------------------------------------------------ open redirect
    private void analyzeOpenRedirect(String domain, ScanResult r, List<String> verdicts) {
        // Sondas HEAD com parâmetro de retorno p/ domínio .example
        // (inexistente): lê só o Location, nunca segue o redirect.
        List<String> confirmedParams = new ArrayList<>();
        boolean answered = false;
        for (String param : OpenRedirect.PARAMS) {
            if (cancelled) break;
            String url = "https://" + domain + "/?" + param + "="
                    + java.net.URLEncoder.encode(OpenRedirect.TEST_URL,
                            java.nio.charset.StandardCharsets.UTF_8);
            Probe p = probe(url, "HEAD", false, false);
            if (p == null) continue;
            answered = true;
            if (p.status >= 300 && p.status < 400 && OpenRedirect.confirmed(p.location))
                confirmedParams.add(param);
        }
        if (!confirmedParams.isEmpty()) {
            verdicts.add("Redirecionamento aberto: CONFIRMADO — parâmetro(s) "
                    + join(confirmedParams, ", ") + " levam p/ domínio externo");
            add(r, Finding.Severity.MEDIO, "Redirecionamento aberto (open redirect)",
                    "GET/HEAD https://" + domain + "/?" + confirmedParams.get(0) + "="
                            + OpenRedirect.TEST_URL + " respondeu redirect p/ "
                            + OpenRedirect.TEST_HOST + " (domínio de teste inexistente).",
                    "Qualquer pessoa monta um link com o seu domínio oficial que desemboca num site falso — phishing convincente p/ clientes e funcionários, e trampolim p/ fluxos de login/OAuth.",
                    "Aceite só caminhos relativos ou uma lista fechada de destinos no parâmetro de retorno; rejeite URL absoluta de outro domínio.",
                    8,
                    "1) Agente pediu a página inicial com ?" + confirmedParams.get(0)
                            + "= apontando p/ um domínio de teste que não existe. 2) O servidor respondeu mandando o visitante p/ lá. O redirect não foi seguido — a prova é o header Location.",
                    "Rode a simulação de novo: o parâmetro de retorno externo não deve mais gerar redirect p/ fora do seu domínio.");
        } else if (answered) {
            verdicts.add("Redirecionamento aberto: parâmetros de retorno comuns não levam p/ fora — hipótese refutada");
            r.facts.add("Open redirect: next/url/returnUrl externos não aceitos na raiz");
        } else {
            verdicts.add("Redirecionamento aberto: INCONCLUSIVO (sondas sem resposta)");
        }
    }

    // ------------------------------------------------------------ robots.txt
    private void analyzeRobots(String domain, ScanResult r, List<String> verdicts) {
        // Um GET no arquivo público. Nenhuma rota listada é acessada:
        // a prova é o próprio mapa publicado pelo dono.
        Probe p = probe("https://" + domain + "/robots.txt", "GET", false, true);
        if (p == null || p.status != 200 || p.body == null) {
            verdicts.add("robots.txt: sem arquivo público legível — nada a mapear");
            return;
        }
        RobotsPolicy.Result rb = RobotsPolicy.evaluate(p.body);
        if (!rb.present) {
            verdicts.add("robots.txt: resposta 200 sem diretivas (catch-all/SPA?) — inconclusivo, sem achado");
            return;
        }
        r.facts.add("robots.txt: " + rb.disallowCount + " rota(s) em Disallow");
        if (!rb.weak()) {
            verdicts.add("robots.txt: Disallow só com rotas comuns — hipótese refutada");
            return;
        }
        verdicts.add("robots.txt: CONFIRMADO — mapa público de rota(s) sensível(is): "
                + join(rb.sensitivePaths, ", "));
        add(r, rb.severe ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                "robots.txt entrega mapa de rotas sensíveis",
                "GET https://" + domain + "/robots.txt lista em Disallow: "
                        + join(rb.sensitivePaths, ", ") + ".",
                "robots.txt não bloqueia ninguém — só pede p/ buscador não indexar. Listar backup/config/staging/interno entrega ao atacante o mapa das portas que você queria esconder, sem ele precisar adivinhar rota nenhuma.",
                "Não use robots.txt como proteção: tire as rotas sensíveis do Disallow (ou deixe só o genérico), exija autenticação/restrição por IP nessas rotas e, se a rota não deveria existir publicamente, remova-a do servidor.",
                rb.severe ? 8 : 4,
                "1) Agente leu o /robots.txt público, como qualquer visitante. 2) O Disallow apontou direto p/ rota(s) sensível(is). Nenhuma rota listada foi acessada — a entrada demonstrada é o mapa.",
                "Rode a simulação de novo: o robots.txt não deve mais listar rota sensível; confira também que essas rotas exigem login.");
    }


    private void analyzeSitemap(String domain, ScanResult r, List<String> verdicts) {
        // Um GET no arquivo público. Nenhuma URL listada é acessada:
        // a prova é a vitrine publicada pelo dono.
        Probe p = probe("https://" + domain + "/sitemap.xml", "GET", false, true);
        if (p == null || p.status != 200 || p.body == null) {
            verdicts.add("sitemap.xml: sem arquivo público legível — nada a mapear");
            return;
        }
        SitemapPolicy.Result sm = SitemapPolicy.evaluate(p.body);
        if (!sm.present) {
            verdicts.add("sitemap.xml: resposta 200 sem <loc> (catch-all/SPA?) — inconclusivo, sem achado");
            return;
        }
        r.facts.add("sitemap.xml: " + sm.urlCount + " URL(s) listada(s)");
        if (!sm.weak()) {
            verdicts.add("sitemap.xml: só URLs públicas comuns — hipótese refutada");
            return;
        }
        verdicts.add("sitemap.xml: CONFIRMADO — URL(s) que não deviam ser indexadas: "
                + join(sm.sensitiveUrls, ", "));
        add(r, sm.severe ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                "sitemap.xml anuncia rotas que não deviam ser indexadas",
                "GET https://" + domain + "/sitemap.xml lista: "
                        + join(sm.sensitiveUrls, ", ") + ".",
                "O sitemap existe p/ buscador indexar página pública. Listar login/admin/staging/backup — ou URL com token — anuncia p/ qualquer visitante as portas que não deveriam aparecer, sem o atacante precisar adivinhar rota nenhuma.",
                "Gere o sitemap só com páginas públicas indexáveis: tire login/admin/staging/backup/interno e qualquer URL com token/senha da query, e confira que essas rotas exigem autenticação.",
                sm.severe ? 8 : 4,
                "1) Agente leu o /sitemap.xml público, como qualquer visitante. 2) A lista apontou direto p/ rota(s) sensível(is). Nenhuma URL listada foi acessada — a entrada demonstrada é o anúncio.",
                "Rode a simulação de novo: o sitemap não deve mais listar rota sensível nem URL com token.");
    }

    private void analyzeSecurityTxt(String domain, ScanResult r, List<String> verdicts) {
        // Um GET no arquivo público; nenhum contato listado é acessado.
        Probe p = probe("https://" + domain + "/.well-known/security.txt", "GET", false, true);
        if (p == null || p.status != 200 || p.body == null) {
            verdicts.add("security.txt: ausente (opcional, mas sem canal p/ reporte de falha)");
            r.facts.add("Sem /.well-known/security.txt (opcional: canal para pesquisadores reportarem falhas)");
            return;
        }
        SecurityTxtPolicy.Result st = SecurityTxtPolicy.evaluate(p.body, System.currentTimeMillis());
        if (!st.present) {
            verdicts.add("security.txt: resposta 200 sem campos RFC 9116 (catch-all/SPA?) — inconclusivo, sem achado");
            return;
        }
        if (!st.weak()) {
            verdicts.add("security.txt: presente e válido (Contact + Expires em dia) — hipótese refutada");
            r.facts.add("Boa prática: /.well-known/security.txt presente e válido");
            return;
        }
        verdicts.add("security.txt: CONFIRMADO — presente, mas falho: " + join(st.weaknesses, "; "));
        add(r, Finding.Severity.BAIXO,
                "security.txt presente, mas não cumpre o papel",
                "GET https://" + domain + "/.well-known/security.txt: " + join(st.weaknesses, "; ") + ".",
                "Quem encontra uma falha no seu site usa o security.txt p/ saber p/ onde reportar. Arquivo vencido ou sem contato faz o reporte ir p/ lugar nenhum — ou nem acontecer — e a falha continua aberta p/ quem ataca.",
                "Publique Contact em https:// ou mailto: monitorado e Expires em ISO 8601 UTC com menos de 1 ano, renovando antes de vencer (RFC 9116).",
                4,
                "1) Agente leu o /.well-known/security.txt público. 2) Os campos não sustentam um canal de reporte confiável. Nenhum contato listado foi acessado.",
                "Rode a simulação de novo: o security.txt deve aparecer válido, com Contact seguro e Expires em dia.");
    }

    private void analyzeChangePassword(String domain, ScanResult r, List<String> verdicts) {
        // Um GET sem seguir o redirect e sem ler corpo: nenhum
        // formulário de troca de senha é acessado.
        Probe p = probe("https://" + domain + "/.well-known/change-password", "GET", false, false);
        if (p == null) {
            verdicts.add("change-password: sem resposta — inconclusivo");
            return;
        }
        ChangePasswordPolicy.Result cp =
                ChangePasswordPolicy.evaluate(domain, p.status, p.location);
        if (!cp.present) {
            verdicts.add("change-password: ausente (opcional p/ gerenciadores de senha)");
            return;
        }
        if (!cp.weak()) {
            verdicts.add("change-password: presente e apontando p/ o próprio domínio — hipótese refutada");
            r.facts.add("Boa prática: /.well-known/change-password presente");
            return;
        }
        verdicts.add("change-password: CONFIRMADO — " + join(cp.weaknesses, "; "));
        add(r, cp.severe ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                "Troca de senha (.well-known/change-password) aponta p/ fora",
                "GET https://" + domain + "/.well-known/change-password → HTTP "
                        + p.status + " Location: " + cp.target + " (" + join(cp.weaknesses, "; ") + ").",
                "Gerenciadores de senha mandam o usuário p/ essa URL na hora de trocar a senha. Destino em http, com segredo na URL ou em domínio alheio expõe justamente a senha nova — ou treina o usuário a digitar senha fora do seu site.",
                "Redirecione /.well-known/change-password p/ a página de troca de senha no próprio domínio, só https, sem token na query. Se usa provedor de identidade externo, confirme que o domínio é dele.",
                cp.severe ? 8 : 4,
                "1) Agente pediu a URL conhecida de troca de senha, como um gerenciador faria. 2) O destino não é a página segura do próprio domínio. Nenhum formulário foi acessado e nenhuma senha foi tocada.",
                "Rode a simulação de novo: o change-password deve apontar p/ https no próprio domínio, sem segredo na URL.");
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
        return probe(url, method, followRedirects, readBody, null);
    }

    private Probe probe(String url, String method, boolean followRedirects, boolean readBody,
                        String originHeader) {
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
                if (originHeader != null) conn.setRequestProperty("Origin", originHeader);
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
                    Probe nextProbe = probe(current, method, followRedirects, readBody, originHeader);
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
