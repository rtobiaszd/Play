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
}
