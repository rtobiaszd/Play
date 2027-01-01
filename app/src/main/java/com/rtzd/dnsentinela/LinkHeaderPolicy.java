package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Header Link — v0.50.0.
 *
 * O header Link manda o navegador buscar recursos antes da hora
 * (preload/modulepreload/prefetch/prerender/preconnect). Uso
 * legítimo: acelerar os próprios arquivos em https. O risco:
 * script/style em http:// a partir de página https (conteúdo
 * misto executável, interceptável), código vindo de host externo
 * sem integridade (cadeia de suprimento — quem compromete aquele
 * host roda script na sua origem) e prerender/prefetch externo
 * (o navegador do visitante contata terceiro sem ele clicar,
 * vazando IP/presença). Só leitura do header já recebido —
 * nenhum recurso é buscado.
 */
public final class LinkHeaderPolicy {

    public static final class Result {
        public boolean present;
        public boolean severe;
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private static final Pattern ENTRY = Pattern.compile(
            "<([^>]*)>\\s*((?:;[^,]*)?)");

    private LinkHeaderPolicy() { }

    public static Result evaluate(String link, String domain) {
        Result r = new Result();
        if (link == null || link.trim().isEmpty()) return r;
        r.present = true;
        String own = domain == null ? ""
                : domain.trim().toLowerCase(Locale.ROOT);
        Matcher m = ENTRY.matcher(link);
        boolean any = false;
        while (m.find()) {
            any = true;
            String url = m.group(1).trim();
            String params = m.group(2).toLowerCase(Locale.ROOT);
            String rel = param(params, "rel");
            String as = param(params, "as");
            boolean code = as.equals("script") || as.equals("style")
                    || rel.contains("modulepreload")
                    || url.toLowerCase(Locale.ROOT).matches(
                            ".*\\.(js|mjs|css)(\\?.*)?");
            boolean fetchAhead = rel.contains("preload")
                    || rel.contains("prefetch")
                    || rel.contains("prerender")
                    || rel.contains("preconnect")
                    || rel.contains("dns-prefetch");
            if (!fetchAhead) continue;
            String host = hostOf(url);
            boolean external = host != null && !own.isEmpty()
                    && !host.equals(own) && !host.endsWith("." + own);
            if (url.toLowerCase(Locale.ROOT).startsWith("http://")) {
                if (code) r.severe = true;
                r.weaknesses.add("Link rel=" + rel + " em http:// ("
                        + host + "): recurso buscado sem TLS a partir "
                        + "de página https");
            } else if (external && code) {
                r.weaknesses.add("Link rel=" + rel + " de código de "
                        + "host externo (" + host + ") sem garantia "
                        + "de integridade declarada");
            } else if (external && (rel.contains("prerender")
                    || rel.contains("prefetch"))) {
                r.weaknesses.add("Link rel=" + rel + " externo ("
                        + host + "): navegador do visitante contata "
                        + "terceiro sem clique");
            }
        }
        if (!any) {
            r.weaknesses.add("header Link sem entrada válida "
                    + "<url>; rel=... (navegador ignora)");
        }
        return r;
    }

    private static String param(String params, String name) {
        Matcher m = Pattern.compile(
                name + "\\s*=\\s*\"?([^\";]+)\"?").matcher(params);
        return m.find() ? m.group(1).trim() : "";
    }

    private static String hostOf(String url) {
        Matcher m = Pattern.compile(
                "^[a-z][a-z0-9+.-]*://([^/:?#]+)",
                Pattern.CASE_INSENSITIVE).matcher(url.trim());
        if (m.find()) return m.group(1).toLowerCase(Locale.ROOT);
        if (url.startsWith("//")) {
            Matcher m2 = Pattern.compile("^//([^/:?#]+)").matcher(url);
            if (m2.find()) return m2.group(1).toLowerCase(Locale.ROOT);
        }
        return null;
    }
}
