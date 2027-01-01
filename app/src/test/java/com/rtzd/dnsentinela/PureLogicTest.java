package com.rtzd.dnsentinela;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.Test;

/**
 * Testes unitários da lógica pura (v0.11.0): escopo autorizado,
 * anti-falso-positivo, chave estável do histórico e fingerprint.
 * Rodam com {@code gradle testDebugUnitTest} — sem rede e sem Android.
 * São a rede de segurança das regras que decidem se um achado é real
 * e se um alvo pode ser testado: regressão aqui vira falso positivo
 * ou teste fora do escopo, então cada regra tem caso positivo e negativo.
 */
public class PureLogicTest {

    // ---------------------------------------------------------- DANE/BIMI

    @Test
    public void daneTlsaEBimiParse() {
        assertEquals("mail.exemplo.com", DnsTrust.mxHost("10 mail.exemplo.com."));
        assertEquals(null, DnsTrust.mxHost("0 ."));
        int[] p = DnsTrust.parseTlsa("3 1 1 ABCDEF0123456789");
        assertTrue(p != null && p[0] == 3 && p[1] == 1 && p[2] == 1);
        assertEquals(null, DnsTrust.parseTlsa("9 1 1 ABCDEF0123456789"));
        assertEquals(null, DnsTrust.parseTlsa("3 1 1 xyz"));
        assertEquals("https://exemplo.com/logo.svg",
                DnsTrust.bimiTag("v=BIMI1; l=https://exemplo.com/logo.svg; a=", "l"));
        assertEquals(null, DnsTrust.bimiTag("v=BIMI1; l=https://exemplo.com/logo.svg; a=", "a"));
        assertTrue(DnsTrust.dmarcStrongForBimi("v=DMARC1; p=reject; rua=mailto:d@exemplo.com"));
        assertFalse(DnsTrust.dmarcStrongForBimi("v=DMARC1; p=none"));
        assertFalse(DnsTrust.dmarcStrongForBimi(null));
    }

    // ---------------------------------------------------------- escopo

    @Test
    public void escopoDominioCobreSubdominioMasNaoSufixoFalso() {
        List<String> scope = ScopeRegistry.parse("meudominio.com.br");
        assertTrue(ScopeRegistry.isInScope(scope, "meudominio.com.br"));
        assertTrue(ScopeRegistry.isInScope(scope, "homolog.meudominio.com.br"));
        assertFalse(ScopeRegistry.isInScope(scope, "meudominio.com.br.evil.com"));
        assertFalse(ScopeRegistry.isInScope(scope, "naomeudominio.com.br"));
        assertFalse(ScopeRegistry.isInScope(scope, "outro.com.br"));
    }

    @Test
    public void escopoCuringaSoSubdominioECidrRespeitaPrefixo() {
        List<String> scope = ScopeRegistry.parse("*.empresa.com, 203.0.113.0/24");
        assertTrue(ScopeRegistry.isInScope(scope, "app.empresa.com"));
        assertFalse(ScopeRegistry.isInScope(scope, "empresa.com"));
        assertTrue(ScopeRegistry.isInScope(scope, "203.0.113.77"));
        assertFalse(ScopeRegistry.isInScope(scope, "203.0.114.77"));
    }

    @Test
    public void escopoNormalizaUrlColadaERecusaInvalido() {
        assertEquals("empresa.com",
                ScopeRegistry.normalizeEntry("https://Empresa.com:8443/login"));
        assertEquals(null, ScopeRegistry.normalizeEntry("sem-ponto"));
        assertEquals(null, ScopeRegistry.normalizeEntry("999.1.1.1"));
        assertEquals(1, ScopeRegistry.parse("a.com, a.com").size());
    }

    // ------------------------------------------- anti-falso-positivo

    private RouteValidator.Meta meta(int status, String type, long len, String etag) {
        return new RouteValidator.Meta(status, type, len, etag, null);
    }

    @Test
    public void rotaIdenticaAoCatchAllEhFalsoPositivo() {
        RouteValidator.Result r = RouteValidator.classify(
                StackFingerprint.Kind.SENSITIVE, "/.env",
                meta(200, "text/html", 5120, "\"abc\""),
                Collections.singletonList(meta(200, "text/html", 5120, "\"abc\"")));
        assertEquals(RouteValidator.Verdict.FALSE_POSITIVE, r.verdict);
    }

    @Test
    public void arquivoSensivelDistintoDoCatchAllConfirma() {
        RouteValidator.Result r = RouteValidator.classify(
                StackFingerprint.Kind.SENSITIVE, "/.env",
                meta(200, "text/plain", 180, null),
                Collections.singletonList(meta(200, "text/html", 5120, "\"abc\"")));
        assertEquals(RouteValidator.Verdict.CONFIRMED, r.verdict);
    }

    @Test
    public void arquivoSensivelEmHtmlEhInconclusivo() {
        RouteValidator.Result r = RouteValidator.classify(
                StackFingerprint.Kind.SENSITIVE, "/.env",
                meta(200, "text/html; charset=utf-8", 900, null),
                Collections.singletonList(meta(404, "text/html", 300, null)));
        assertEquals(RouteValidator.Verdict.INCONCLUSIVE, r.verdict);
    }

    // ------------------------------------------------------- histórico

    private Finding finding(String title) {
        return new Finding(Finding.Severity.ALTO, title, "d", "i", "f", 10);
    }

    @Test
    public void chaveEstavelIgnoraVersaoMasPreservaCveERota() {
        assertEquals(ScanHistory.keyFor(finding("WordPress 6.4 desatualizado")),
                ScanHistory.keyFor(finding("WordPress 6.5 desatualizado")));
        assertFalse(ScanHistory.keyFor(finding("Falha CVE-2021-41773 no servidor"))
                .equals(ScanHistory.keyFor(finding("Falha CVE-2021-42013 no servidor"))));
        assertFalse(ScanHistory.keyFor(finding("Arquivo exposto: /.env"))
                .equals(ScanHistory.keyFor(finding("Arquivo exposto: /.git/config"))));
    }

    @Test
    public void comparacaoSeparaFechadoAbertoENovo() {
        ScanHistory.Entry before = new ScanHistory.Entry("ataque", "a.com", 1L, 60);
        before.items.add(new ScanHistory.Item("k1", "Fechou", Finding.Severity.ALTO));
        before.items.add(new ScanHistory.Item("k2", "Continua", Finding.Severity.ALTO));
        ScanHistory.Entry after = new ScanHistory.Entry("ataque", "a.com", 2L, 75);
        after.items.add(new ScanHistory.Item("k2", "Continua", Finding.Severity.ALTO));
        after.items.add(new ScanHistory.Item("k3", "Novo", Finding.Severity.MEDIO));
        ScanHistory.Comparison c = ScanHistory.compare(before, after);
        assertEquals(1, c.closed.size());
        assertEquals(1, c.stillOpen.size());
        assertEquals(1, c.newFindings.size());
        assertEquals(15, c.scoreDelta());
    }

    @Test
    public void evolucaoDoScoreAgrupaPorAlvo() {
        List<ScanHistory.Entry> entries = Arrays.asList(
                new ScanHistory.Entry("dns", "a.com", 3L, 90),
                new ScanHistory.Entry("dns", "a.com", 1L, 40),
                new ScanHistory.Entry("dns", "a.com", 2L, 65),
                new ScanHistory.Entry("dns", "b.com", 1L, 50));
        String trend = ScanHistory.trendText(entries);
        // Só a.com (2+ execuções), em ordem cronológica, escala fixa.
        assertTrue(trend.contains("a.com"));
        assertFalse(trend.contains("b.com"));
        assertTrue(trend.contains("40 → 90/100 (+50) em 3 execuções"));
        assertTrue(trend.contains("melhor 90"));
        assertTrue(ScanHistory.historySummary(entries).contains("Evolução do score"));
        assertEquals("", ScanHistory.trendText(
                Arrays.asList(new ScanHistory.Entry("dns", "x.com", 1L, 10))));
    }

    // ----------------------------------------------------- fingerprint

    @Test
    public void fingerprintDetectaStackEComparaVersoes() {
        Map<String, String> headers = new HashMap<>();
        headers.put("server", "Apache/2.4.49");
        headers.put("x-powered-by", "PHP/7.4.3");
        List<StackFingerprint.Hit> hits =
                StackFingerprint.detect(headers, "<html></html>", null);
        assertFalse(hits.isEmpty());
        assertTrue(StackFingerprint.compare("2.4.49", "2.4.50") < 0);
        assertTrue(StackFingerprint.compare("6.10", "6.9") > 0);
        assertEquals(0, StackFingerprint.compare("1.2.3", "1.2.3"));
        // Sem stack reconhecida, a enumeração ampla de rotas não é vazia.
        assertFalse(StackFingerprint.routesFor(
                Collections.<StackFingerprint.Hit>emptyList()).isEmpty());
    }

    @Test
    public void historicoSerializaIdaEVoltaETemTeto() {
        ScanHistory.Entry e = new ScanHistory.Entry("dns", "a.com", 42L, 80);
        e.items.add(new ScanHistory.Item("k", "Título com acento", Finding.Severity.BAIXO));
        List<ScanHistory.Entry> back =
                ScanHistory.deserialize(ScanHistory.serialize(Arrays.asList(e)));
        assertEquals(1, back.size());
        assertEquals("Título com acento", back.get(0).items.get(0).title);
        List<ScanHistory.Entry> many = new java.util.ArrayList<>();
        for (int i = 0; i < ScanHistory.MAX_ENTRIES + 5; i++)
            many = ScanHistory.appendCapped(many,
                    new ScanHistory.Entry("dns", "a.com", i, 50));
        assertEquals(ScanHistory.MAX_ENTRIES, many.size());
    }

    @Test public void pdfWrapPreservaConteudoEIndentacao() {
        String longLine = "  - " + "palavra ".repeat(30).trim();
        java.util.List<String> wrapped = PdfExporter.wrapLines(
                "# Título\ncurta\n" + longLine, 40);
        assertEquals("# Título", wrapped.get(0));
        assertEquals("curta", wrapped.get(1));
        for (String l : wrapped) assertTrue(l.length() <= 44);
        String joined = String.join(" ", wrapped);
        assertTrue(joined.contains("palavra palavra"));
        assertEquals(0, PdfExporter.wrapLines(null, 40).size());
    }

    @Test public void fabricantePorMacOuiEAleatorio() {
        assertEquals("Raspberry Pi", MacVendor.vendorOf("b8:27:eb:01:02:03"));
        assertEquals("Ubiquiti (UniFi)", MacVendor.vendorOf("24-A4-3C-AA-BB-CC"));
        assertTrue(MacVendor.label("50:c7:bf:00:11:22").contains("TP-Link"));
        // localmente administrado = aleatório: OUI não identifica
        assertTrue(MacVendor.isRandomized("da:a6:32:01:02:03"));
        assertEquals(null, MacVendor.vendorOf("da:a6:32:01:02:03"));
        assertTrue(MacVendor.label("da:a6:32:01:02:03").contains("aleatório"));
        assertEquals(null, MacVendor.vendorOf("00:99:88:77:66:55"));
        assertTrue(MacVendor.label("00:99:88:77:66:55").contains("desconhecido"));
        assertEquals(null, MacVendor.normalize("não é mac"));
        assertEquals("MAC não disponível", MacVendor.label(null));
    }

    @Test public void resumoExecutivoPriorizaEVeredito() {
        ScanResult r = new ScanResult("Ataque autorizado", "exemplo.com");
        r.findings.add(new Finding(Finding.Severity.INFO, "Fato", "d", "i", "f", 0));
        r.findings.add(new Finding(Finding.Severity.MEDIO, "Sem DMARC", "d", "i", "Publique DMARC.", 10));
        r.findings.add(new Finding(Finding.Severity.CRITICO, "Arquivo .env exposto em /.env", "d", "i", "Remova o .env público.", 30));
        String md = ExecutiveSummary.markdown(r);
        assertTrue(md.contains("Resumo executivo"));
        assertTrue(md.contains("1 crítica(s)"));
        assertTrue(md.indexOf(".env") < md.indexOf("DMARC")); // crítico/explorável primeiro
        assertTrue(ExecutiveSummary.verdict(r.findings).contains("crítico"));
        ScanResult limpo = new ScanResult("DNS", "ok.com");
        limpo.findings.add(new Finding(Finding.Severity.INFO, "Fato", "d", "i", "f", 0));
        assertTrue(ExecutiveSummary.verdict(limpo.findings).contains("Nenhuma brecha"));
        assertEquals(0, ExecutiveSummary.actionableByExploitability(limpo.findings).size());
        assertEquals(0, ExecutiveSummary.count(null, Finding.Severity.ALTO));
    }

    @Test public void llmPlugavelPromptEParse() {
        assertEquals("https://api.exemplo.com/v1",
                LlmAdvisor.normalizeBaseUrl(" https://api.exemplo.com/v1/ "));
        assertEquals(null, LlmAdvisor.normalizeBaseUrl("api.exemplo.com"));
        assertEquals(null, LlmAdvisor.normalizeBaseUrl(""));
        assertTrue(LlmAdvisor.isConfigured("http://192.168.0.10:11434/v1", "llama3.1"));
        assertTrue(!LlmAdvisor.isConfigured("https://x.com/v1", " "));
        ScanResult r = new ScanResult("DNS", "exemplo.com");
        r.findings.add(new Finding(Finding.Severity.ALTO, "Sem DMARC", "evidência",
                "i", "Publique DMARC.", 10));
        r.findings.add(new Finding(Finding.Severity.INFO, "Fato interno", "d", "i", "f", 0));
        String prompt = LlmAdvisor.buildPrompt(r);
        assertTrue(prompt.contains("Sem DMARC"));
        assertTrue(prompt.contains("Publique DMARC."));
        assertTrue(!prompt.contains("Fato interno")); // INFO fora do resumo enviado
        String body = LlmAdvisor.requestBody("modelo\"x", "linha1\nlinha2");
        assertTrue(body.contains("modelo\\\"x"));
        assertTrue(body.contains("linha1\\nlinha2"));
        assertEquals("Feche o DMARC primeiro.\nDepois TLS.",
                LlmAdvisor.extractContent("{\"choices\":[{\"message\":{\"role\":\"assistant\","
                        + "\"content\":\"Feche o DMARC primeiro.\\nDepois TLS.\"}}]}"));
        assertEquals("ação", LlmAdvisor.extractContent(
                "{\"choices\":[{\"message\":{\"content\":\"a\\u00e7\\u00e3o\"}}]}"));
        assertEquals(null, LlmAdvisor.extractContent("{\"erro\":true}"));
        assertTrue(LlmAdvisor.reportSection("llama3.1", "parecer").contains("llama3.1"));
    }

    @Test public void corsRefletidoECuringa() {
        String o = "https://origem-teste.dnsentinela.example";
        assertEquals(CorsPolicy.Verdict.REFLETIDO_COM_CREDENCIAIS,
                CorsPolicy.evaluate(o, o, "true"));
        assertEquals(CorsPolicy.Verdict.REFLETIDO_SEM_CREDENCIAIS,
                CorsPolicy.evaluate(o, o, null));
        assertEquals(CorsPolicy.Verdict.CURINGA_COM_CREDENCIAIS,
                CorsPolicy.evaluate(o, "*", "true"));
        assertEquals(CorsPolicy.Verdict.CURINGA_PUBLICO,
                CorsPolicy.evaluate(o, "*", "false"));
        assertEquals(CorsPolicy.Verdict.FECHADO,
                CorsPolicy.evaluate(o, "https://app.exemplo.com", "true"));
        assertEquals(CorsPolicy.Verdict.FECHADO, CorsPolicy.evaluate(o, null, "true"));
    }

    @Test public void metodosHttpAnunciados() {
        HttpMethods.Result ok = HttpMethods.evaluate("GET, HEAD, POST, OPTIONS", null);
        assertTrue(ok.announced() && !ok.trace && !ok.connect && ok.writeMethods.isEmpty());
        HttpMethods.Result trace = HttpMethods.evaluate("get, head, trace", null);
        assertTrue(trace.trace);
        HttpMethods.Result proxy = HttpMethods.evaluate(null, "GET, CONNECT, PUT, DELETE");
        assertTrue(proxy.connect);
        assertEquals(2, proxy.writeMethods.size());
        assertTrue(!HttpMethods.evaluate(null, null).announced());
        assertTrue(!HttpMethods.evaluate("", "  ").announced());
        // lixo não vira método; duplicado não repete
        HttpMethods.Result lixo = HttpMethods.evaluate("GET, GET, <script>, PATCH", null);
        assertEquals(2, lixo.methods.size());
        assertEquals(1, lixo.writeMethods.size());
    }

    @Test public void redirecionamentoAberto() {
        assertTrue(OpenRedirect.confirmed("https://origem-teste.dnsentinela.example/"));
        assertTrue(OpenRedirect.confirmed("//origem-teste.dnsentinela.example/login"));
        assertTrue(OpenRedirect.confirmed("https://user@origem-teste.dnsentinela.example:8443/x"));
        // relativo, próprio domínio e destino fixo não confirmam
        assertTrue(!OpenRedirect.confirmed("/dashboard"));
        assertTrue(!OpenRedirect.confirmed("https://www.exemplo.com/"));
        assertTrue(!OpenRedirect.confirmed(null));
        assertEquals(null, OpenRedirect.hostOf("/relativo?next=x"));
        assertEquals("exemplo.com", OpenRedirect.hostOf("https://exemplo.com:443/a?b=1"));
    }

    @Test public void cspFraca() {
        assertTrue(!CspPolicy.evaluate(null).present);
        assertTrue(CspPolicy.evaluate("default-src 'self'; script-src 'self' 'unsafe-inline'").weak());
        assertTrue(CspPolicy.evaluate("default-src *").weak());
        assertTrue(CspPolicy.evaluate("script-src 'self' 'unsafe-eval' data:").weak());
        assertTrue(CspPolicy.evaluate("img-src 'self'").weak()); // sem script/default
        // nonce mitiga unsafe-inline; política fechada não acusa
        assertTrue(!CspPolicy.evaluate(
                "default-src 'self'; script-src 'nonce-abc123' 'unsafe-inline'").weak());
        assertTrue(!CspPolicy.evaluate(
                "default-src 'self'; script-src 'self' https://cdn.exemplo.com; frame-ancestors 'none'").weak());
    }

    @Test public void hstsFraco() {
        assertTrue(!HstsPolicy.evaluate(null).present);
        assertTrue(HstsPolicy.evaluate("max-age=0").disabled);
        assertTrue(HstsPolicy.evaluate("includeSubDomains").disabled);
        assertTrue(HstsPolicy.evaluate("max-age=86400; includeSubDomains").weak());
        assertTrue(HstsPolicy.evaluate("max-age=31536000").weak()); // sem subdomínios
        assertTrue(HstsPolicy.evaluate("max-age=31536000; preload").weak());
        assertTrue(!HstsPolicy.evaluate("max-age=31536000; includeSubDomains; preload").weak());
        assertTrue(!HstsPolicy.evaluate("MAX-AGE=15552000; includeSubDomains").weak());
    }

    @Test public void antiClickjackingFraco() {
        assertTrue(!FramePolicy.evaluate(null, null).present);
        assertTrue(FramePolicy.evaluate("ALLOWALL", null).open);
        assertTrue(FramePolicy.evaluate("ALLOW-FROM https://parceiro.example", null).weak());
        assertTrue(FramePolicy.evaluate("SAME-ORIGIN", null).weak()); // inválido, ignorado
        assertTrue(FramePolicy.evaluate("DENY", "frame-ancestors *").open); // CSP tem precedência
        assertTrue(FramePolicy.evaluate(null, "default-src 'self'; frame-ancestors http:").weak());
        assertTrue(!FramePolicy.evaluate("DENY", null).weak());
        assertTrue(!FramePolicy.evaluate("sameorigin", null).weak());
        assertTrue(!FramePolicy.evaluate("ALLOWALL", "frame-ancestors 'self'").weak());
        assertTrue(!FramePolicy.evaluate(null, "frame-ancestors 'none'").weak());
    }

    @Test public void cookiesFracos() {
        // valor contendo "secure" não conta como flag (parse de atributos)
        assertTrue(CookiePolicy.evaluate("sessao=secure123; Path=/").weak());
        assertTrue(CookiePolicy.evaluate("id=1; SameSite=None; HttpOnly").severe);
        assertTrue(!CookiePolicy.evaluate("id=1; SameSite=None; Secure; HttpOnly").severe);
        assertTrue(CookiePolicy.evaluate("__Host-sessao=1; Secure; HttpOnly; SameSite=Lax; Domain=exemplo.com; Path=/").severe);
        assertTrue(CookiePolicy.evaluate("__Secure-id=1; HttpOnly; SameSite=Lax").severe);
        assertTrue(CookiePolicy.evaluate("id=1; Secure; HttpOnly; SameSite=Lax; Max-Age=99999999").weak());
        assertTrue(!CookiePolicy.evaluate("__Host-sessao=1; Secure; HttpOnly; SameSite=Strict; Path=/").weak());
        assertEquals("sessao", CookiePolicy.evaluate("sessao=abc; Secure").name);
    }

    @Test public void referrerENosniffFracos() {
        assertTrue(!MiscHeaderPolicy.evaluate(null, null).present);
        assertTrue(MiscHeaderPolicy.evaluate("unsafe-url", "nosniff").leaksFullUrl);
        assertTrue(MiscHeaderPolicy.evaluate("no-referrer-when-downgrade", null).weak());
        assertTrue(MiscHeaderPolicy.evaluate("politica-inventada", null).weak());
        assertTrue(MiscHeaderPolicy.evaluate(null, "no-sniff").weak());
        // último valor reconhecido vence; valores seguros não acusam
        assertTrue(!MiscHeaderPolicy.evaluate(
                "unsafe-url, strict-origin-when-cross-origin", "NOSNIFF").weak());
        assertTrue(!MiscHeaderPolicy.evaluate("same-origin", "nosniff").weak());
        assertTrue(!MiscHeaderPolicy.evaluate("origin-when-cross-origin", null).weak());
    }

    @Test public void permissoesECoopFracos() {
        assertTrue(!FeaturePolicy.evaluate(null, null).present);
        assertTrue(FeaturePolicy.evaluate("camera=*, microphone=()", null).openToAll);
        assertTrue(FeaturePolicy.evaluate("geolocation=(*)", null).openToAll);
        assertTrue(FeaturePolicy.evaluate(null, "unsafe-none").weak());
        assertTrue(FeaturePolicy.evaluate(null, "valor-inventado").weak());
        // restrito a self / desligado / COOP forte não acusa
        assertTrue(!FeaturePolicy.evaluate(
                "camera=(), microphone=(), geolocation=(self), payment=(self)",
                "same-origin").weak());
        assertTrue(!FeaturePolicy.evaluate("fullscreen=*", "same-origin-allow-popups").weak());
        assertTrue(!FeaturePolicy.evaluate(null, "same-origin; report-to=endpoint").weak());
    }

    @Test public void corpECoepFracos() {
        assertTrue(!CrossOriginPolicy.evaluate(null, null).present);
        assertTrue(CrossOriginPolicy.evaluate("cross-origin", null).openToAll);
        assertTrue(CrossOriginPolicy.evaluate("valor-inventado", null).weak());
        assertTrue(CrossOriginPolicy.evaluate(null, "require").weak());
        // restrito / isolamento válido / padrão explícito não acusa
        assertTrue(!CrossOriginPolicy.evaluate("same-origin", "require-corp").weak());
        assertTrue(!CrossOriginPolicy.evaluate("same-site", "credentialless").weak());
        assertTrue(!CrossOriginPolicy.evaluate(null, "unsafe-none").weak());
    }

    @Test public void cachePublicoComCookie() {
        assertTrue(!CachePolicy.evaluate(null, true).present);
        assertTrue(CachePolicy.evaluate("public, max-age=3600", true).sharedWithCookie);
        assertTrue(CachePolicy.evaluate("s-maxage=600", true).sharedWithCookie);
        assertTrue(CachePolicy.evaluate("max-age=abc", false).weak());
        // public sem cookie é estático legítimo; private/no-store vencem
        assertTrue(!CachePolicy.evaluate("public, max-age=3600", false).weak());
        assertTrue(!CachePolicy.evaluate("private, no-store", true).weak());
        assertTrue(!CachePolicy.evaluate("public, no-store", true).weak());
        assertTrue(!CachePolicy.evaluate("no-cache, max-age=0, must-revalidate", true).weak());
    }

    @Test public void redePrivadaLiberada() {
        assertTrue(!PrivateNetworkPolicy.evaluate(null, true).present);
        assertTrue(PrivateNetworkPolicy.evaluate("true", true).exposedToExternal);
        assertTrue(PrivateNetworkPolicy.evaluate(" TRUE ", false).granted);
        assertTrue(!PrivateNetworkPolicy.evaluate("true", false).exposedToExternal);
        assertTrue(PrivateNetworkPolicy.evaluate("yes", true).weak());
        assertTrue(!PrivateNetworkPolicy.evaluate("yes", true).granted);
        assertTrue(!PrivateNetworkPolicy.evaluate("", true).present);
    }

    @Test public void varyOriginAusente() {
        assertTrue(VaryPolicy.evaluate(null, true).missingOrigin);
        assertTrue(VaryPolicy.evaluate("Accept-Encoding", true).weak());
        assertTrue(!VaryPolicy.evaluate("Origin", true).weak());
        assertTrue(!VaryPolicy.evaluate("accept-encoding, ORIGIN", true).weak());
        assertTrue(!VaryPolicy.evaluate("*", true).weak());
        // CORS curinga/ausente não depende da origem: sem Vary não acusa
        assertTrue(!VaryPolicy.evaluate(null, false).weak());
        assertTrue(!VaryPolicy.evaluate("Accept-Encoding", false).weak());
    }

    @Test public void headersLegadosPerigosos() {
        assertTrue(!LegacyHeaderPolicy.evaluate(null, null).present);
        assertTrue(LegacyHeaderPolicy.evaluate("1; mode=block", null).weak());
        assertTrue(LegacyHeaderPolicy.evaluate("1", null).weak());
        assertTrue(LegacyHeaderPolicy.evaluate("all-allowed", null).weak());
        assertTrue(LegacyHeaderPolicy.evaluate(null, "all").open);
        assertTrue(LegacyHeaderPolicy.evaluate(null, "tudo").weak());
        // desligado/restrito não acusa
        assertTrue(!LegacyHeaderPolicy.evaluate("0", "none").weak());
        assertTrue(!LegacyHeaderPolicy.evaluate("0", "master-only").weak());
        assertTrue(!LegacyHeaderPolicy.evaluate(null, "by-content-type").weak());
    }

    @Test public void cspSoReportOnly() {
        assertTrue(!CspReportOnlyPolicy.evaluate(null, null).present);
        assertTrue(CspReportOnlyPolicy.evaluate(null,
                "default-src 'self'; report-uri /csp").onlyReportOnly);
        assertTrue(CspReportOnlyPolicy.evaluate("",
                "default-src 'self'").weak());
        // sem endpoint de relatório, a fraqueza cita o aviso ausente
        assertTrue(CspReportOnlyPolicy.evaluate(null, "default-src 'self'")
                .weaknesses.get(0).contains("report-uri"));
        // encenação ao lado da CSP que bloqueia não acusa
        assertTrue(!CspReportOnlyPolicy.evaluate("default-src 'self'",
                "default-src 'none'").weak());
        assertTrue(!CspReportOnlyPolicy.evaluate("default-src 'self'", null).present);
    }

    @Test public void cspSemDiretivasQueNaoHerdam() {
        assertTrue(!CspDirectivePolicy.evaluate(null).present);
        // default-src fechado NÃO cobre base-uri/form-action
        CspDirectivePolicy.Result r = CspDirectivePolicy.evaluate(
                "default-src 'none'; script-src 'self'");
        assertEquals(2, r.weaknesses.size());
        // as três declaradas: sem achado
        assertTrue(!CspDirectivePolicy.evaluate(
                "default-src 'self'; base-uri 'self'; form-action 'self';"
                + " object-src 'none'").weak());
        // abertas acusam as três
        assertEquals(3, CspDirectivePolicy.evaluate(
                "base-uri *; form-action http:; object-src *").weaknesses.size());
        // sem CSP alguma não é este achado (ausência é outro)
        assertTrue(!CspDirectivePolicy.evaluate("").weak());
    }

    @Test public void caaQueNaoRestringe() {
        assertTrue(!CaaPolicy.evaluate(null).present);
        // só iodef: qualquer CA emite (severo)
        CaaPolicy.Result r = CaaPolicy.evaluate(
                java.util.Arrays.asList("0 iodef \"mailto:a@b.example\""));
        assertTrue(r.severe && r.weak());
        // issue + iodef: fechado, sem achado
        assertTrue(!CaaPolicy.evaluate(java.util.Arrays.asList(
                "0 issue \"letsencrypt.org\"",
                "0 iodef \"mailto:a@b.example\"")).weak());
        // issue sem iodef: baixo
        assertEquals(1, CaaPolicy.evaluate(java.util.Arrays.asList(
                "0 issue \"letsencrypt.org\"")).weaknesses.size());
        // issue ";" bloqueia tudo: fato, sem fraqueza
        CaaPolicy.Result blocked = CaaPolicy.evaluate(
                java.util.Arrays.asList("0 issue \";\""));
        assertTrue(blocked.blocksAll && !blocked.weak());
        // tag crítica desconhecida acusa
        assertTrue(CaaPolicy.evaluate(java.util.Arrays.asList(
                "128 desconhecida \"x\"",
                "0 issue \"letsencrypt.org\"",
                "0 iodef \"mailto:a@b.example\"")).weak());
    }

    @Test public void dmarcForteSoEmParte() {
        assertTrue(!DmarcPolicy.evaluate(null).present);
        // reject completo, sem pct/sp: sem achado
        assertTrue(!DmarcPolicy.evaluate(
                "v=DMARC1; p=reject; rua=mailto:a@b.example").weak());
        // pct parcial acusa; pct=0 é severo
        assertTrue(DmarcPolicy.evaluate(
                "v=DMARC1; p=reject; pct=10").weak());
        assertTrue(DmarcPolicy.evaluate(
                "v=DMARC1; p=reject; pct=0").severe);
        // pct=100 explícito não acusa
        assertTrue(!DmarcPolicy.evaluate(
                "v=DMARC1; p=reject; pct=100").weak());
        // sp=none sob p=reject: severo; sp igual não acusa
        assertTrue(DmarcPolicy.evaluate(
                "v=DMARC1; p=reject; sp=none").severe);
        assertTrue(!DmarcPolicy.evaluate(
                "v=DMARC1; p=reject; sp=reject").weak());
        // p inválido: registro ignorado pelo provedor
        assertTrue(DmarcPolicy.evaluate("v=DMARC1; p=block").severe);
        // p=none sozinho não duplica o achado já existente
        assertTrue(!DmarcPolicy.evaluate("v=DMARC1; p=none").weak());
    }

    @Test public void spfPresenteMasQuebrado() {
        assertTrue(!SpfPolicy.evaluate(null).present);
        // SPF simples e restritivo: sem achado
        assertTrue(!SpfPolicy.evaluate(java.util.Collections.singletonList(
                "v=spf1 include:_spf.google.com -all")).weak());
        // dois registros = permerror severo
        assertTrue(SpfPolicy.evaluate(java.util.Arrays.asList(
                "v=spf1 -all", "v=spf1 ~all")).severe);
        // 11 includes estouram o limite de 10 consultas
        StringBuilder many = new StringBuilder("v=spf1");
        for (int i = 0; i < 11; i++) many.append(" include:a").append(i).append(".example");
        many.append(" -all");
        SpfPolicy.Result over = SpfPolicy.evaluate(
                java.util.Collections.singletonList(many.toString()));
        assertTrue(over.severe && over.lookups == 11);
        // ptr obsoleto e redirect+all acusam sem severidade
        assertTrue(SpfPolicy.evaluate(java.util.Collections.singletonList(
                "v=spf1 ptr -all")).weak());
        assertTrue(SpfPolicy.evaluate(java.util.Collections.singletonList(
                "v=spf1 redirect=_spf.example -all")).weak());
        // ip4/ip6 não contam como consulta
        assertTrue(!SpfPolicy.evaluate(java.util.Collections.singletonList(
                "v=spf1 ip4:203.0.113.0/24 ip6:2001:db8::/32 -all")).weak());
    }

    @Test public void dkimPublicadoMasEnfraquecido() {
        assertTrue(!DkimPolicy.evaluate(null).present);
        assertTrue(!DkimPolicy.evaluate(
                "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3").weak());
        assertTrue(!DkimPolicy.evaluate(
                "v=DKIM1; k=ed25519; h=sha256; p=abc").weak());
        // t=y: modo de teste, severo
        assertTrue(DkimPolicy.evaluate(
                "v=DKIM1; t=y; p=abc").severe);
        // t=s sozinho não acusa
        assertTrue(!DkimPolicy.evaluate(
                "v=DKIM1; t=s; p=abc").weak());
        // h=sha1 sem sha256 acusa; com sha256 não
        assertTrue(DkimPolicy.evaluate(
                "v=DKIM1; h=sha1; p=abc").weak());
        assertTrue(!DkimPolicy.evaluate(
                "v=DKIM1; h=sha1:sha256; p=abc").weak());
        // k desconhecido e v inválido: severo
        assertTrue(DkimPolicy.evaluate(
                "v=DKIM1; k=dsa; p=abc").severe);
        assertTrue(DkimPolicy.evaluate(
                "v=DKIM2; p=abc").severe);
        // g=* acusa sem severidade
        assertTrue(DkimPolicy.evaluate(
                "v=DKIM1; g=*; p=abc").weak());
    }

    @Test public void dnsCuringa() {
        assertTrue(!WildcardDns.evaluate(null).present);
        assertTrue(!WildcardDns.evaluate(
                java.util.Collections.emptyList()).present);
        WildcardDns.Result ip = WildcardDns.evaluate(
                java.util.Collections.singletonList("203.0.113.10"));
        assertTrue(ip.present && !ip.alias);
        WildcardDns.Result cname = WildcardDns.evaluate(
                java.util.Arrays.asList("alvo.example.net.", "203.0.113.10"));
        assertTrue(cname.present && cname.alias && cname.answers.size() == 2);
        assertTrue(WildcardDns.isIp("2001:db8::1"));
        assertTrue(!WildcardDns.isIp("alvo.example.net."));
    }

    @Test public void cnamePenduradoTakeover() {
        assertTrue(!DanglingCname.evaluate(null, false).present);
        // alvo que resolve não acusa, mesmo em serviço reivindicável
        assertTrue(!DanglingCname.evaluate("meusite.github.io.", true).weak());
        // pendurado + serviço conhecido = severo
        DanglingCname.Result sev = DanglingCname.evaluate("meusite.github.io.", false);
        assertTrue(sev.severe && "GitHub Pages".equals(sev.service));
        assertTrue(DanglingCname.evaluate("app.herokuapp.com", false).severe);
        // pendurado p/ alvo desconhecido acusa sem severidade máxima
        DanglingCname.Result dang = DanglingCname.evaluate("velho.example.net.", false);
        assertTrue(dang.weak() && !dang.severe && dang.service == null);
        // sem confirmação de resolução não acusa
        assertTrue(!DanglingCname.evaluate("meusite.github.io", null).weak());
        // sufixo sem rótulo de tenant não é serviço; truque de sufixo não conta
        assertTrue(DanglingCname.serviceOf("github.io") == null);
        assertTrue(DanglingCname.serviceOf("github.io.evil.example") == null);
        assertTrue(DanglingCname.serviceOf("evilgithub.io") == null);
    }

    @Test public void robotsMapaSensivel() {
        assertTrue(!RobotsPolicy.evaluate(null).present);
        // catch-all HTML não é robots.txt
        assertTrue(!RobotsPolicy.evaluate("<html>user agent</html>").present);
        // Disallow comum não acusa
        RobotsPolicy.Result ok = RobotsPolicy.evaluate(
                "User-agent: *\nDisallow: /carrinho/\nDisallow: /busca\nDisallow: /wp-admin/\n");
        assertTrue(ok.present && !ok.weak() && ok.disallowCount == 3);
        // rota sensível acusa sem severidade máxima
        RobotsPolicy.Result weak = RobotsPolicy.evaluate(
                "User-agent: *\nDisallow: /backup/ # antigo\nDisallow: /staging/\n");
        assertTrue(weak.weak() && !weak.severe && weak.sensitivePaths.size() == 2);
        // segredo/arquivo sensível no mapa = severo
        RobotsPolicy.Result sev = RobotsPolicy.evaluate(
                "User-agent: *\nDisallow: /.env\nDisallow: /relatorio?token=abc\n");
        assertTrue(sev.severe && sev.weak());
        // substring não vira falso positivo; Disallow vazio e raiz ignorados
        RobotsPolicy.Result fp = RobotsPolicy.evaluate(
                "User-agent: *\nDisallow:\nDisallow: /\nDisallow: /administracao-publica/\n");
        assertTrue(fp.present && !fp.weak());
    }

    @Test public void sitemapVitrineIndevida() {
        assertTrue(!SitemapPolicy.evaluate(null).present);
        // catch-all HTML sem <loc> não é sitemap
        assertTrue(!SitemapPolicy.evaluate("<html>oi</html>").present);
        // só página pública não acusa; host "admin." não conta
        SitemapPolicy.Result ok = SitemapPolicy.evaluate(
                "<urlset><url><loc>https://exemplo.com/produtos</loc></url>"
                + "<url><loc>https://admin.exemplo.com/</loc></url></urlset>");
        assertTrue(ok.present && !ok.weak() && ok.urlCount == 2);
        // login/staging no sitemap acusa sem severidade máxima
        SitemapPolicy.Result weak = SitemapPolicy.evaluate(
                "<urlset><url><loc>https://exemplo.com/login</loc></url>"
                + "<url><loc>https://exemplo.com/staging/novo</loc></url></urlset>");
        assertTrue(weak.weak() && !weak.severe && weak.sensitiveUrls.size() == 2);
        // token na URL = severo e valor mascarado no relatório
        SitemapPolicy.Result sev = SitemapPolicy.evaluate(
                "<urlset><url><loc>https://exemplo.com/relatorio?token=abc123</loc></url></urlset>");
        assertTrue(sev.severe && sev.weak());
        assertTrue(sev.sensitiveUrls.get(0).contains("token=***"));
        assertTrue(!sev.sensitiveUrls.get(0).contains("abc123"));
    }

    @Test public void securityTxtQualidade() {
        long now = java.time.Instant.parse("2027-01-01T00:00:00Z").toEpochMilli();
        assertTrue(!SecurityTxtPolicy.evaluate(null, now).present);
        assertTrue(!SecurityTxtPolicy.evaluate("<html>oi</html>", now).present);
        SecurityTxtPolicy.Result ok = SecurityTxtPolicy.evaluate(
                "# contato\nContact: mailto:seguranca@exemplo.com\nExpires: 2027-06-01T00:00:00Z\n", now);
        assertTrue(ok.present && !ok.weak());
        SecurityTxtPolicy.Result weak = SecurityTxtPolicy.evaluate(
                "Contact: http://exemplo.com/contato\nExpires: 2026-01-01T00:00:00Z\n", now);
        assertTrue(weak.weak() && weak.weaknesses.size() == 2);
        SecurityTxtPolicy.Result semContato = SecurityTxtPolicy.evaluate(
                "Policy: https://exemplo.com/politica\n", now);
        assertTrue(semContato.weak() && semContato.weaknesses.size() == 2);
        SecurityTxtPolicy.Result invalido = SecurityTxtPolicy.evaluate(
                "Contact: https://exemplo.com/report\nExpires: amanha\n", now);
        assertTrue(invalido.weak() && invalido.weaknesses.size() == 1);
    }

    @Test public void changePasswordDestino() {
        assertTrue(!ChangePasswordPolicy.evaluate("exemplo.com", 404, null).present);
        ChangePasswordPolicy.Result ok = ChangePasswordPolicy.evaluate(
                "exemplo.com", 302, "/conta/trocar-senha");
        assertTrue(ok.present && !ok.weak());
        ChangePasswordPolicy.Result sub = ChangePasswordPolicy.evaluate(
                "exemplo.com", 302, "https://conta.exemplo.com/senha");
        assertTrue(sub.present && !sub.weak());
        ChangePasswordPolicy.Result http = ChangePasswordPolicy.evaluate(
                "exemplo.com", 302, "http://exemplo.com/senha");
        assertTrue(http.weak() && http.severe);
        ChangePasswordPolicy.Result ext = ChangePasswordPolicy.evaluate(
                "exemplo.com", 302, "https://outro-dominio.example/senha?token=valorsecreto123");
        assertTrue(ext.weak() && ext.severe && ext.target.contains("token=<redacted>"));
        assertTrue(!ext.target.contains("valorsecreto123"));
        ChangePasswordPolicy.Result raiz = ChangePasswordPolicy.evaluate(
                "exemplo.com", 302, "/");
        assertTrue(raiz.weak() && !raiz.severe);
        ChangePasswordPolicy.Result direto = ChangePasswordPolicy.evaluate(
                "exemplo.com", 200, null);
        assertTrue(direto.present && !direto.weak());
    }

    @Test public void timingAllowOriginAberto() {
        assertTrue(!TimingPolicy.evaluate(null).present);
        assertTrue(!TimingPolicy.evaluate("").present);
        TimingPolicy.Result ok = TimingPolicy.evaluate(
                "https://monitor.exemplo.com, https://cdn.exemplo.com");
        assertTrue(ok.present && !ok.weak());
        TimingPolicy.Result open = TimingPolicy.evaluate("*");
        assertTrue(open.weak() && open.open);
        TimingPolicy.Result mixed = TimingPolicy.evaluate(
                "https://monitor.exemplo.com, *");
        assertTrue(mixed.weak() && mixed.open);
        TimingPolicy.Result invalid = TimingPolicy.evaluate("exemplo.com");
        assertTrue(invalid.weak() && !invalid.open);
    }

    @Test public void altSvcFracoOuExterno() {
        assertTrue(!AltSvcPolicy.evaluate(null, "exemplo.com").present);
        AltSvcPolicy.Result ok = AltSvcPolicy.evaluate(
                "h3=\":443\"; ma=86400, h2=\":443\"", "exemplo.com");
        assertTrue(ok.present && !ok.weak());
        assertTrue(!AltSvcPolicy.evaluate("clear", "exemplo.com").weak());
        AltSvcPolicy.Result clear = AltSvcPolicy.evaluate(
                "h2c=\":80\"", "exemplo.com");
        assertTrue(clear.weak() && clear.cleartext);
        AltSvcPolicy.Result ext = AltSvcPolicy.evaluate(
                "h3=\"cdn.outro.com:443\"", "exemplo.com");
        assertTrue(ext.weak() && !ext.cleartext);
        assertTrue(!AltSvcPolicy.evaluate(
                "h3=\"cdn.exemplo.com:443\"", "exemplo.com").weak());
        assertTrue(AltSvcPolicy.evaluate("lixo", "exemplo.com").weak());
    }

    @Test public void relatoriosEndpointFracoOuExterno() {
        assertTrue(!ReportingPolicy.evaluate(null, null, "exemplo.com").present);
        ReportingPolicy.Result ok = ReportingPolicy.evaluate(null,
                "default=\"https://monitor.exemplo.com/report\"", "exemplo.com");
        assertTrue(ok.present && !ok.weak());
        ReportingPolicy.Result http = ReportingPolicy.evaluate(
                "{\"endpoints\":[{\"url\":\"http://exemplo.com/r\"}]}",
                null, "exemplo.com");
        assertTrue(http.weak() && http.cleartext);
        ReportingPolicy.Result ext = ReportingPolicy.evaluate(null,
                "default=\"https://coletor.outro.com/r\"", "exemplo.com");
        assertTrue(ext.weak() && !ext.cleartext);
        assertTrue(ReportingPolicy.evaluate("lixo", null, "exemplo.com").weak());
    }

    @Test public void nelPenduradoOuExcessivo() {
        assertTrue(!NelPolicy.evaluate(null, null, null).present);
        NelPolicy.Result ok = NelPolicy.evaluate(
                "{\"report_to\":\"default\",\"max_age\":604800,\"success_fraction\":0.01}",
                null, "default=\"https://monitor.exemplo.com/r\"");
        assertTrue(ok.present && !ok.weak());
        // grupo que nenhum header define = pendurado
        assertTrue(NelPolicy.evaluate(
                "{\"report_to\":\"nel\",\"max_age\":604800}",
                null, "default=\"https://monitor.exemplo.com/r\"").weak());
        // sem max_age e success_fraction=1
        NelPolicy.Result bad = NelPolicy.evaluate(
                "{\"report_to\":\"default\",\"success_fraction\":1}",
                "{\"group\":\"default\",\"max_age\":604800,\"endpoints\":[{\"url\":\"https://exemplo.com/r\"}]}",
                null);
        assertTrue(bad.weak() && bad.weaknesses.size() == 2);
        // fração fora de 0-1 e JSON inválido
        assertTrue(NelPolicy.evaluate(
                "{\"report_to\":\"default\",\"max_age\":10,\"failure_fraction\":2}",
                null, "default=\"https://exemplo.com/r\"").weak());
        assertTrue(NelPolicy.evaluate("lixo", null, null).weak());
    }

    @Test public void serverTimingExpoeBackend() {
        assertTrue(!ServerTimingPolicy.evaluate(null).present);
        // métrica genérica de total é legítima
        ServerTimingPolicy.Result ok =
                ServerTimingPolicy.evaluate("total;dur=123.4");
        assertTrue(ok.present && !ok.weak());
        // etapas internas nomeadas = mapa da arquitetura
        assertTrue(ServerTimingPolicy.evaluate(
                "db;dur=53, cache;dur=2, auth;dur=10").weak());
        // desc= com host/IP interno é severo
        ServerTimingPolicy.Result severe = ServerTimingPolicy.evaluate(
                "app;dur=10;desc=\"db01.internal, replica\"");
        assertTrue(severe.weak() && severe.severe);
        assertTrue(ServerTimingPolicy.evaluate(
                "app;desc=\"10.0.0.5\"").severe);
        // muitas métricas genéricas também expõem a quebra por etapa
        assertTrue(ServerTimingPolicy.evaluate(
                "a;dur=1, b;dur=2, c;dur=3, d;dur=4, e;dur=5").weak());
        // substring não conta: "total" não é token interno
        assertTrue(!ServerTimingPolicy.evaluate(
                "total;desc=\"tempo total\"").weak());
    }

    @Test public void linkRecursoFracoOuExterno() {
        assertTrue(!LinkHeaderPolicy.evaluate(null, "exemplo.com").present);
        // preload do próprio arquivo em https é legítimo
        assertTrue(!LinkHeaderPolicy.evaluate(
                "</app.js>; rel=preload; as=script", "exemplo.com").weak());
        assertTrue(!LinkHeaderPolicy.evaluate(
                "<https://cdn.exemplo.com/app.css>; rel=preload; as=style",
                "exemplo.com").weak());
        // script em http = severo; código externo e prerender externo acusam
        LinkHeaderPolicy.Result http = LinkHeaderPolicy.evaluate(
                "<http://exemplo.com/app.js>; rel=preload; as=script",
                "exemplo.com");
        assertTrue(http.weak() && http.severe);
        assertTrue(LinkHeaderPolicy.evaluate(
                "<https://cdn.terceiro.net/lib.js>; rel=modulepreload",
                "exemplo.com").weak());
        assertTrue(LinkHeaderPolicy.evaluate(
                "<https://terceiro.net/pagina>; rel=prerender",
                "exemplo.com").weak());
        // rel que não busca recurso não acusa; lixo acusa
        assertTrue(!LinkHeaderPolicy.evaluate(
                "<https://terceiro.net/>; rel=canonical",
                "exemplo.com").weak());
        assertTrue(LinkHeaderPolicy.evaluate("lixo", "exemplo.com").weak());
    }

    @Test public void pinagemObsoleta() {
        assertTrue(!DeprecatedPinPolicy.evaluate(null, null, null).present);
        // HPKP curto acusa sem severidade; longo/subdomínios é severo
        DeprecatedPinPolicy.Result curto = DeprecatedPinPolicy.evaluate(
                "pin-sha256=\"abc=\"; max-age=3600", null, null);
        assertTrue(curto.present && curto.weak() && !curto.severe);
        assertTrue(DeprecatedPinPolicy.evaluate(
                "pin-sha256=\"abc=\"; max-age=5184000", null, null).severe);
        assertTrue(DeprecatedPinPolicy.evaluate(
                "pin-sha256=\"abc=\"; max-age=3600; includeSubDomains",
                null, null).severe);
        // report-uri em http é severo; Expect-CT sozinho é baixo
        assertTrue(DeprecatedPinPolicy.evaluate(null,
                "pin-sha256=\"abc=\"; report-uri=\"http://exemplo.com/r\"",
                null).severe);
        DeprecatedPinPolicy.Result ct = DeprecatedPinPolicy.evaluate(
                null, null, "max-age=86400, enforce");
        assertTrue(ct.present && ct.weak() && !ct.severe);
    }

    @Test public void clientHintsAltaEntropia() {
        assertTrue(!ClientHintsPolicy.evaluate(null, null).present);
        // baixa entropia não acusa
        ClientHintsPolicy.Result baixo = ClientHintsPolicy.evaluate(
                "Sec-CH-UA, Sec-CH-UA-Mobile, Sec-CH-UA-Platform", null);
        assertTrue(baixo.present && !baixo.weak());
        // um hint de alta entropia acusa sem severidade
        ClientHintsPolicy.Result um = ClientHintsPolicy.evaluate(
                "Sec-CH-UA-Model", null);
        assertTrue(um.present && um.weak() && !um.severe);
        // pacote de alta entropia é severo
        assertTrue(ClientHintsPolicy.evaluate(
                "Sec-CH-UA-Model, Device-Memory, Downlink, Viewport-Width",
                null).severe);
        // Critical-CH de alta entropia é severo; pendurado acusa
        assertTrue(ClientHintsPolicy.evaluate(
                "Sec-CH-UA-Model", "Sec-CH-UA-Model").severe);
        assertTrue(ClientHintsPolicy.evaluate(
                "Sec-CH-UA", "Sec-CH-UA-Model").weak());
    }

    @Test public void refreshDestinoFracoOuExterno() {
        assertTrue(!RefreshPolicy.evaluate(null, "exemplo.com").present);
        // só recarregar / https no próprio domínio não acusa
        assertTrue(!RefreshPolicy.evaluate("30", "exemplo.com").weak());
        assertTrue(!RefreshPolicy.evaluate(
                "0; url=https://exemplo.com/home", "exemplo.com").weak());
        assertTrue(!RefreshPolicy.evaluate(
                "5; url=https://app.exemplo.com/", "exemplo.com").weak());
        // http é severo; externo imediato é severo, tardio só acusa
        assertTrue(RefreshPolicy.evaluate(
                "0; url=http://exemplo.com/", "exemplo.com").severe);
        assertTrue(RefreshPolicy.evaluate(
                "0; url=https://outro.com/", "exemplo.com").severe);
        RefreshPolicy.Result tardio = RefreshPolicy.evaluate(
                "10; url=https://outro.com/", "exemplo.com");
        assertTrue(tardio.weak() && !tardio.severe);
        // esquema executável e segredo na query são severos
        assertTrue(RefreshPolicy.evaluate(
                "0; url=javascript:alert(1)", "exemplo.com").severe);
        RefreshPolicy.Result segredo = RefreshPolicy.evaluate(
                "0; url=https://exemplo.com/?token=abc123", "exemplo.com");
        assertTrue(segredo.severe);
        assertTrue(!segredo.weaknesses.toString().contains("abc123"));
        // sintaxe inválida acusa sem severidade
        RefreshPolicy.Result invalido = RefreshPolicy.evaluate(
                "logo; url=https://exemplo.com/", "exemplo.com");
        assertTrue(invalido.weak() && !invalido.severe);
    }

    @Test public void originAgentClusterSemIsolamento() {
        assertTrue(!OriginClusterPolicy.evaluate(null).present);
        assertTrue(!OriginClusterPolicy.evaluate("").present);
        // ?1 isola: fato, sem achado
        OriginClusterPolicy.Result isolado =
                OriginClusterPolicy.evaluate("?1");
        assertTrue(isolado.isolated && !isolado.weak());
        // ?0 abre mão do isolamento; valor inválido é ignorado
        assertTrue(OriginClusterPolicy.evaluate("?0").weak());
        assertTrue(OriginClusterPolicy.evaluate("true").weak());
        assertTrue(OriginClusterPolicy.evaluate("1").weak());
    }

    @Test public void nsSemDiversidade() {
        // mesmo domínio-pai = ponto único; provedores distintos não acusam
        assertTrue(NsPolicy.evaluate(java.util.Arrays.asList(
                "ns1.provedor.com.", "ns2.provedor.com.")).weak());
        assertTrue(!NsPolicy.evaluate(java.util.Arrays.asList(
                "ns1.provedor.com", "ns2.outro.net")).weak());
        // duplicado não vira redundância; 0/1 NS acusado à parte
        assertTrue(!NsPolicy.evaluate(java.util.Arrays.asList(
                "ns1.provedor.com", "ns1.provedor.com")).weak());
        assertTrue(!NsPolicy.evaluate(java.util.Collections.emptyList()).weak());
        // sufixo público de dois níveis: pai tem três rótulos
        assertTrue(NsPolicy.evaluate(java.util.Arrays.asList(
                "ns1.dns.com.br", "ns2.dns.com.br")).weak());
        assertTrue(!NsPolicy.evaluate(java.util.Arrays.asList(
                "ns1.dns.com.br", "ns2.outro.com.br")).weak());
    }

    @Test public void conteudoMistoNaPaginaHttps() {
        // script/form em http = ativo severo; query com segredo fora da evidência
        MixedContentPolicy.Result ativo = MixedContentPolicy.evaluate(
                "<script src=\"http://cdn.exemplo.com/a.js?token=abc123\"></script>"
                + "<form action='http://exemplo.com/login'></form>");
        assertTrue(ativo.severe() && ativo.active.size() == 2);
        assertTrue(!ativo.active.toString().contains("abc123"));
        // imagem em http = passivo; https, link de navegação e localhost não acusam
        MixedContentPolicy.Result passivo = MixedContentPolicy.evaluate(
                "<img src=\"http://img.exemplo.com/foto.png\">"
                + "<a href=\"http://exemplo.com/pagina\">ir</a>"
                + "<script src=\"https://cdn.exemplo.com/a.js\"></script>"
                + "<img src=\"http://127.0.0.1:8080/local.png\">");
        assertTrue(passivo.weak() && !passivo.severe()
                && passivo.passive.size() == 1 && passivo.active.isEmpty());
        assertTrue(!MixedContentPolicy.evaluate(null).weak());
        assertTrue(!MixedContentPolicy.evaluate("<p>sem recurso</p>").weak());
    }

    @Test public void sriAusenteEmCodigoExterno() {
        // script externo sem integrity acusa; query fora da evidência
        SriPolicy.Result r = SriPolicy.evaluate(
                "<script src=\"https://cdn.exemplo.com/a.js?token=segredo123\"></script>"
                + "<link rel=\"stylesheet\" href=\"//cdn.exemplo.com/a.css\">", "loja.com.br");
        assertTrue(r.severe() && r.scripts.size() == 1 && r.styles.size() == 1);
        assertTrue(!r.scripts.toString().contains("segredo123"));
        // integrity válido, próprio host/subdomínio, relativo e link comum não acusam
        assertTrue(!SriPolicy.evaluate(
                "<script src=\"https://cdn.exemplo.com/a.js\" integrity=\"sha384-abcDEF123+/=\" crossorigin=\"anonymous\"></script>"
                + "<script src=\"https://static.loja.com.br/a.js\"></script>"
                + "<script src=\"/local.js\"></script>"
                + "<link rel=\"icon\" href=\"https://cdn.exemplo.com/f.ico\">", "loja.com.br").weak());
        // integrity malformado conta como inválido
        assertTrue(SriPolicy.evaluate(
                "<script src=\"https://cdn.exemplo.com/a.js\" integrity=\"md5-xyz\"></script>",
                "loja.com.br").severe());
        assertTrue(!SriPolicy.evaluate(null, "loja.com.br").weak());
    }
}
