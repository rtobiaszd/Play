package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Referrer-Policy / X-Content-Type-Options fracos — v0.26.0.
 *
 * Ter o header não basta: Referrer-Policy: unsafe-url manda a URL
 * completa (caminho + query, onde moram tokens de reset/confirmação)
 * para qualquer site de destino, inclusive HTTP; valor inválido é
 * ignorado pelo navegador e volta o padrão. X-Content-Type-Options
 * só vale com o valor exato "nosniff" — qualquer outro é ignorado e
 * o navegador volta a farejar o tipo do conteúdo (MIME sniffing).
 * Só leitura dos headers já recebidos, nenhuma sonda nova.
 */
public final class MiscHeaderPolicy {

    public static final class Result {
        public boolean present;
        public boolean leaksFullUrl; // unsafe-url
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private MiscHeaderPolicy() { }

    public static Result evaluate(String referrerPolicy, String contentTypeOptions) {
        Result r = new Result();
        if (referrerPolicy != null && !referrerPolicy.trim().isEmpty()) {
            r.present = true;
            // Com vários valores separados por vírgula, vale o último
            // reconhecido pelo navegador.
            String effective = null;
            for (String token : referrerPolicy.split(",")) {
                String t = token.trim().toLowerCase(Locale.ROOT);
                switch (t) {
                    case "no-referrer":
                    case "no-referrer-when-downgrade":
                    case "origin":
                    case "origin-when-cross-origin":
                    case "same-origin":
                    case "strict-origin":
                    case "strict-origin-when-cross-origin":
                    case "unsafe-url":
                        effective = t;
                        break;
                    default:
                        break;
                }
            }
            if (effective == null) {
                r.weaknesses.add("Referrer-Policy com valor inválido (\""
                        + referrerPolicy.trim()
                        + "\") — o navegador ignora e usa o padrão");
            } else if ("unsafe-url".equals(effective)) {
                r.leaksFullUrl = true;
                r.weaknesses.add("Referrer-Policy: unsafe-url (URL completa, "
                        + "com caminho e query, enviada a qualquer destino, "
                        + "inclusive HTTP)");
            } else if ("no-referrer-when-downgrade".equals(effective)) {
                r.weaknesses.add("Referrer-Policy: no-referrer-when-downgrade "
                        + "(URL completa enviada a outros sites HTTPS)");
            }
        }
        if (contentTypeOptions != null && !contentTypeOptions.trim().isEmpty()) {
            r.present = true;
            if (!"nosniff".equals(contentTypeOptions.trim().toLowerCase(Locale.ROOT))) {
                r.weaknesses.add("X-Content-Type-Options com valor inválido (\""
                        + contentTypeOptions.trim()
                        + "\") — só \"nosniff\" vale, o resto é ignorado");
            }
        }
        return r;
    }
}
