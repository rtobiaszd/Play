package com.rtzd.dnsentinela;

import java.util.List;
import java.util.Locale;

/**
 * Anti-falso-positivo para rotas que respondem HTTP 200 (v0.6.0).
 *
 * Problema real: muito site responde 200 para QUALQUER caminho — SPA
 * catch-all, página de erro customizada com status 200 ("soft-404"),
 * WAF/CDN entregando página genérica. Status sozinho vira achado falso
 * ("/.env exposto!") e destrói a confiança no relatório, justamente
 * para quem já foi hackeado e precisa saber por onde entraram de verdade.
 *
 * Solução sem baixar conteúdo sensível: comparar os METADADOS da
 * resposta (Content-Type, Content-Length, ETag, Last-Modified — tudo
 * de um HEAD, corpo nunca lido) com linhas de base de rotas que
 * sabidamente não existem. Se a rota "exposta" é indistinguível da
 * página de erro/catch-all, é falso positivo provável. Se um arquivo
 * sensível (.env, backup, config) responde text/html igual ao site,
 * é página genérica, não o arquivo — inconclusivo, não crítico.
 * Só vira achado confirmado quando a resposta é distinta da linha de
 * base E compatível com o que a rota deveria ser.
 *
 * Lógica pura e testável: nenhuma rede aqui.
 */
public class RouteValidator {

    public enum Verdict { CONFIRMED, FALSE_POSITIVE, INCONCLUSIVE }

    /** Metadados de uma resposta HEAD (corpo nunca lido). */
    public static class Meta {
        public final int status;
        public final String contentType;   // normalizado, sem charset (pode ser null)
        public final long contentLength;   // -1 = não informado
        public final String etag;          // pode ser null
        public final String lastModified;  // pode ser null

        public Meta(int status, String contentType, long contentLength,
                    String etag, String lastModified) {
            this.status = status;
            this.contentType = normalizeType(contentType);
            this.contentLength = contentLength;
            this.etag = etag;
            this.lastModified = lastModified;
        }

        public String describe() {
            StringBuilder sb = new StringBuilder();
            sb.append("HTTP ").append(status);
            if (contentType != null) sb.append(", ").append(contentType);
            if (contentLength >= 0) sb.append(", ").append(contentLength).append(" bytes");
            if (etag != null) sb.append(", ETag ").append(etag);
            return sb.toString();
        }
    }

    public static class Result {
        public final Verdict verdict;
        public final String reason; // explicação pt-BR p/ relatório/UI
        Result(Verdict v, String r) { verdict = v; reason = r; }
    }

    public static String normalizeType(String ct) {
        if (ct == null) return null;
        String t = ct.split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
        return t.isEmpty() ? null : t;
    }

    /**
     * Classifica uma rota que respondeu 200.
     *
     * @param kind      tipo da rota (sensível/debug/painel/docs/health)
     * @param path      caminho sondado (ex.: "/.env")
     * @param meta      metadados da resposta da rota
     * @param baselines metadados de rotas inexistentes (1–2 amostras)
     */
    public static Result classify(StackFingerprint.Kind kind, String path,
                                  Meta meta, List<Meta> baselines) {
        if (meta.status != 200)
            return new Result(Verdict.INCONCLUSIVE,
                    "status " + meta.status + " não é 200 — validação anti-falso-positivo não se aplica");

        boolean baselineOpen = false;   // alguma rota inexistente respondeu 200
        boolean baselineKnown = false;  // alguma linha de base respondeu algo
        for (Meta b : baselines) {
            if (b == null) continue;
            baselineKnown = true;
            if (b.status == 200) {
                baselineOpen = true;
                // Indistinguível da página genérica? ETag igual é prova
                // forte; mesmo tipo+tamanho também (soft-404/SPA shell).
                if (meta.etag != null && meta.etag.equals(b.etag))
                    return new Result(Verdict.FALSE_POSITIVE,
                            "resposta idêntica à de rota inexistente (mesmo ETag " + meta.etag
                                    + ") — página genérica catch-all/soft-404, não é a rota real");
                if (meta.contentLength > 0 && meta.contentLength == b.contentLength
                        && sameType(meta, b))
                    return new Result(Verdict.FALSE_POSITIVE,
                            "mesmo tipo e tamanho (" + meta.describe()
                                    + ") da página servida para rota inexistente — catch-all/soft-404 provável");
                if (meta.contentLength > 0 && meta.contentLength == b.contentLength
                        && meta.lastModified != null
                        && meta.lastModified.equals(b.lastModified))
                    return new Result(Verdict.FALSE_POSITIVE,
                            "mesmo tamanho e Last-Modified da rota inexistente — página genérica provável");
            }
        }

        boolean html = "text/html".equals(meta.contentType)
                || "application/xhtml+xml".equals(meta.contentType);

        // Arquivo sensível de verdade quase nunca é text/html: .env,
        // backup, config, log e dump são texto puro/binário/JSON.
        // HTML aqui = página de erro/login/WAF com status 200.
        if (kind == StackFingerprint.Kind.SENSITIVE && html)
            return new Result(Verdict.INCONCLUSIVE,
                    "respondeu 200 mas como text/html (" + meta.describe()
                            + ") — arquivo sensível real seria texto puro/binário; provável página genérica/erro com status 200 (soft-404). Confira manualmente no navegador: se abrir o arquivo, é exposição real");

        // JSON esperado em rota .json: HTML já caiu acima; JSON confirma.
        // Sem nenhum metadado e com catch-all aberto, não dá para provar.
        boolean noMeta = meta.contentType == null && meta.contentLength < 0
                && meta.etag == null;
        if (noMeta && baselineOpen)
            return new Result(Verdict.INCONCLUSIVE,
                    "200 sem metadados (tipo/tamanho/ETag ausentes) num site que responde 200 até para rota inexistente — impossível distinguir exposição real de catch-all só pelo status");

        if (!baselineKnown)
            return new Result(Verdict.INCONCLUSIVE,
                    "sem linha de base (rota inexistente não respondeu) — 200 registrado, mas sem comparação anti-falso-positivo");

        if (baselineOpen)
            return new Result(Verdict.CONFIRMED,
                    "resposta distinta da página genérica do site (" + meta.describe()
                            + " vs linha de base de rota inexistente) — exposição real, não é catch-all");

        return new Result(Verdict.CONFIRMED,
                "o servidor distingue rota inexistente (linha de base não deu 200) e esta respondeu 200 ("
                        + meta.describe() + ") — exposição real");
    }

    private static boolean sameType(Meta a, Meta b) {
        if (a.contentType == null || b.contentType == null) return false;
        return a.contentType.equals(b.contentType);
    }
}
