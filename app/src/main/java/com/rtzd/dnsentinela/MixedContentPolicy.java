package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Conteúdo misto na página inicial HTTPS — v0.56.0.
 *
 * Página HTTPS que carrega script/iframe/formulário por http:// entrega
 * a um interceptador de rede o controle do conteúdo ativo (script
 * alterado roda na origem segura) ou dos dados enviados pelo
 * formulário. Recurso passivo (imagem/vídeo/áudio) vaza e pode ser
 * trocado, sem executar código. Link de navegação (<a href>) NÃO é
 * conteúdo misto e não é acusado. Só leitura do HTML público já
 * baixado; evidência guarda apenas tag + host (query/fragmento fora,
 * podem conter token).
 */
public final class MixedContentPolicy {

    public static final class Result {
        public final List<String> active = new ArrayList<>();
        public final List<String> passive = new ArrayList<>();
        public boolean weak() { return !active.isEmpty() || !passive.isEmpty(); }
        public boolean severe() { return !active.isEmpty(); }
    }

    private static final Pattern TAG = Pattern.compile(
            "<(script|iframe|form|link|img|video|audio|source|embed|object)\\b([^>]*)>",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern ATTR = Pattern.compile(
            "(?:src|href|action|data)\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))",
            Pattern.CASE_INSENSITIVE);

    private MixedContentPolicy() { }

    public static Result evaluate(String html) {
        Result r = new Result();
        if (html == null || html.isEmpty()) return r;
        Set<String> seenActive = new LinkedHashSet<>();
        Set<String> seenPassive = new LinkedHashSet<>();
        Matcher tags = TAG.matcher(html);
        while (tags.find()) {
            String tag = tags.group(1).toLowerCase(Locale.ROOT);
            Matcher attr = ATTR.matcher(tags.group(2));
            if (!attr.find()) continue;
            String url = firstNonNull(attr.group(1), attr.group(2), attr.group(3));
            if (url == null) continue;
            url = url.trim();
            if (!url.toLowerCase(Locale.ROOT).startsWith("http://")) continue;
            String host = hostOf(url);
            if (host.isEmpty() || host.equals("localhost")
                    || host.startsWith("127.") || host.equals("[::1]")) continue;
            String evidence = "<" + tag + "> http://" + host + "/…";
            boolean active = tag.equals("script") || tag.equals("iframe")
                    || tag.equals("form") || tag.equals("embed")
                    || tag.equals("object") || tag.equals("link");
            (active ? seenActive : seenPassive).add(evidence);
        }
        r.active.addAll(seenActive);
        r.passive.addAll(seenPassive);
        return r;
    }

    private static String firstNonNull(String... values) {
        for (String v : values) if (v != null) return v;
        return null;
    }

    /** Host sem porta, usuário, caminho, query nem fragmento. */
    static String hostOf(String url) {
        String rest = url.substring("http://".length());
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
        return authority.toLowerCase(Locale.ROOT);
    }
}
