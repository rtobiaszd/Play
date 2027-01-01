package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * sitemap.xml como vitrine indevida — v0.42.0.
 *
 * O sitemap é público e existe p/ buscador indexar página pública.
 * Quando ele lista URL de login/admin/staging/backup/interno — ou
 * pior, URL com token/senha na query — o dono anuncia p/ qualquer
 * visitante (e p/ atacante) exatamente as portas que não deveriam
 * ser indexadas. A sonda é um GET no arquivo público; nenhuma URL
 * listada é acessada. URL pública comum não é acusada, e resposta
 * catch-all sem <loc> é inconclusiva. Valores de token nunca são
 * copiados p/ o relatório: a URL é mascarada antes de guardar.
 */
public final class SitemapPolicy {

    private static final Pattern LOC = Pattern.compile(
            "(?is)<loc>\\s*([^<\\s]+)\\s*</loc>");

    private static final String[] SENSITIVE = {
        "admin", "login", "wp-admin", "backup", "backups", "config",
        "private", "privado", "internal", "interno", "staging",
        "homologacao", "dump", "secret", "segredo", "debug",
        "console", "restrito", "restrita", "painel-interno",
    };
    private static final String[] SEVERE_MARKERS = {
        ".env", ".git", "wp-config", "id_rsa",
        "token=", "password=", "senha=", "api_key=", "apikey=",
        "access_token=", "auth=",
    };

    public static final class Result {
        public boolean present;      // corpo parece sitemap de verdade
        public int urlCount;
        public final List<String> sensitiveUrls = new ArrayList<>();
        public boolean severe;       // segredo/arquivo sensível na URL
        public boolean weak() { return !sensitiveUrls.isEmpty(); }
    }

    private SitemapPolicy() { }

    public static Result evaluate(String body) {
        Result r = new Result();
        if (body == null) return r;
        Matcher m = LOC.matcher(body);
        while (m.find()) {
            String url = m.group(1).replace("&amp;", "&").trim();
            if (url.isEmpty()) continue;
            r.present = true;
            r.urlCount++;
            if (isSensitive(url)) {
                String masked = mask(url);
                if (r.sensitiveUrls.size() < 8
                        && !r.sensitiveUrls.contains(masked))
                    r.sensitiveUrls.add(masked);
                String lower = url.toLowerCase(Locale.ROOT);
                for (String marker : SEVERE_MARKERS)
                    if (lower.contains(marker)) r.severe = true;
            }
        }
        if (!r.weak()) r.severe = false;
        return r;
    }

    static boolean isSensitive(String url) {
        String u = url.toLowerCase(Locale.ROOT);
        for (String marker : SEVERE_MARKERS) if (u.contains(marker)) return true;
        // Só o caminho conta p/ segmento: host "admin.example.com"
        // público não acusa; "/admin/..." sim.
        String path = u;
        int scheme = path.indexOf("://");
        if (scheme >= 0) {
            int slash = path.indexOf('/', scheme + 3);
            path = slash >= 0 ? path.substring(slash) : "/";
        }
        for (String seg : path.split("[/?&=._\\-]+")) {
            for (String s : SENSITIVE) if (seg.equals(s)) return true;
        }
        return false;
    }

    /** Mascara valor de parâmetro sensível antes de ir p/ relatório. */
    static String mask(String url) {
        return url.replaceAll("(?i)(token|password|senha|api_key|apikey"
                + "|access_token|auth)=[^&\\s]*", "$1=***");
    }
}
