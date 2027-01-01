package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * SRI ausente/inválido em código de origem externa — v0.57.0.
 *
 * Script (ou CSS) carregado de outro host executa/estiliza na origem
 * do site: se a CDN ou a conta do fornecedor for comprometida, o
 * código trocado roda na página logada do visitante. O atributo
 * integrity (SRI) faz o navegador recusar arquivo cujo hash não
 * bate. Só leitura do HTML público já baixado; evidência guarda
 * apenas tag + host (query/fragmento fora, podem conter token).
 * Recurso do próprio host/subdomínio não é acusado.
 */
public final class SriPolicy {

    public static final class Result {
        public final List<String> scripts = new ArrayList<>();
        public final List<String> styles = new ArrayList<>();
        public boolean weak() { return !scripts.isEmpty() || !styles.isEmpty(); }
        public boolean severe() { return !scripts.isEmpty(); }
    }

    private static final Pattern TAG = Pattern.compile(
            "<(script|link)\\b([^>]*)>", Pattern.CASE_INSENSITIVE);
    private static final Pattern INTEGRITY = Pattern.compile(
            "(sha256|sha384|sha512)-[A-Za-z0-9+/=_-]+");

    private SriPolicy() { }

    public static Result evaluate(String html, String ownHost) {
        Result r = new Result();
        if (html == null || html.isEmpty()) return r;
        String own = normalize(ownHost);
        Set<String> seenScripts = new LinkedHashSet<>();
        Set<String> seenStyles = new LinkedHashSet<>();
        Matcher tags = TAG.matcher(html);
        while (tags.find()) {
            String tag = tags.group(1).toLowerCase(Locale.ROOT);
            String attrs = tags.group(2);
            boolean script = tag.equals("script");
            if (!script) {
                String rel = attr(attrs, "rel");
                if (rel == null || !rel.toLowerCase(Locale.ROOT).contains("stylesheet")) continue;
            }
            String url = attr(attrs, script ? "src" : "href");
            if (url == null) continue;
            url = url.trim();
            String host = externalHost(url);
            if (host.isEmpty() || isOwn(host, own)) continue;
            String integrity = attr(attrs, "integrity");
            boolean valid = false;
            if (integrity != null) {
                for (String token : integrity.trim().split("\\s+")) {
                    String hash = token.split("\\?", 2)[0];
                    if (INTEGRITY.matcher(hash).matches()) { valid = true; break; }
                }
            }
            if (valid) continue;
            String evidence = "<" + tag + "> https://" + host + "/… "
                    + (integrity == null ? "sem integrity" : "integrity inválido");
            (script ? seenScripts : seenStyles).add(evidence);
        }
        r.scripts.addAll(seenScripts);
        r.styles.addAll(seenStyles);
        return r;
    }

    private static String attr(String attrs, String name) {
        Matcher m = Pattern.compile("\\b" + name + "\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))",
                Pattern.CASE_INSENSITIVE).matcher(attrs);
        if (!m.find()) return null;
        for (int i = 1; i <= 3; i++) if (m.group(i) != null) return m.group(i);
        return null;
    }

    /** Host de URL absoluta https:// ou //host; vazio se relativa/http. */
    static String externalHost(String url) {
        String lower = url.toLowerCase(Locale.ROOT);
        String rest;
        if (lower.startsWith("https://")) rest = url.substring(8);
        else if (url.startsWith("//")) rest = url.substring(2);
        else return "";
        int end = rest.length();
        for (char c : new char[] {'/', '?', '#'}) {
            int i = rest.indexOf(c);
            if (i >= 0 && i < end) end = i;
        }
        String authority = rest.substring(0, end);
        int at = authority.lastIndexOf('@');
        if (at >= 0) authority = authority.substring(at + 1);
        if (!authority.startsWith("[")) {
            int colon = authority.indexOf(':');
            if (colon >= 0) authority = authority.substring(0, colon);
        }
        return normalize(authority);
    }

    private static String normalize(String host) {
        if (host == null) return "";
        String h = host.trim().toLowerCase(Locale.ROOT);
        if (h.endsWith(".")) h = h.substring(0, h.length() - 1);
        if (h.startsWith("www.")) h = h.substring(4);
        return h;
    }

    private static boolean isOwn(String host, String own) {
        return !own.isEmpty() && (host.equals(own) || host.endsWith("." + own));
    }
}
