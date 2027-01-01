package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Cookies fracos — v0.25.0.
 *
 * Parse de verdade dos atributos do Set-Cookie (o valor é descartado,
 * nunca guardado nem reportado): a checagem antiga por substring
 * aceitava um valor contendo "secure" como se fosse a flag. Além de
 * Secure/HttpOnly/SameSite ausentes, acusa SameSite=None sem Secure
 * (navegador rejeita ou o cookie viaja cross-site facilitando CSRF),
 * prefixos __Host-/__Secure- declarados sem cumprir as regras (o
 * navegador descarta o cookie — proteção que não existe) e validade
 * maior que 400 dias. Só leitura do header já recebido.
 */
public final class CookiePolicy {

    public static final class Result {
        public String name = "";
        public final List<String> weaknesses = new ArrayList<>();
        public boolean severe; // SameSite=None sem Secure ou prefixo inválido
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private CookiePolicy() { }

    public static Result evaluate(String setCookie) {
        Result r = new Result();
        if (setCookie == null) return r;
        String[] parts = setCookie.split(";");
        if (parts.length == 0) return r;
        String first = parts[0].trim();
        int eq = first.indexOf('=');
        r.name = (eq >= 0 ? first.substring(0, eq) : first).trim();
        if (r.name.isEmpty()) return r;

        boolean secure = false, httpOnly = false, hasDomain = false;
        String sameSite = null, path = null;
        long maxAge = -1;
        for (int i = 1; i < parts.length; i++) {
            String attr = parts[i].trim();
            int aeq = attr.indexOf('=');
            String key = (aeq >= 0 ? attr.substring(0, aeq) : attr)
                    .trim().toLowerCase(Locale.ROOT);
            String value = aeq >= 0 ? attr.substring(aeq + 1).trim() : "";
            switch (key) {
                case "secure": secure = true; break;
                case "httponly": httpOnly = true; break;
                case "samesite": sameSite = value.toLowerCase(Locale.ROOT); break;
                case "domain": hasDomain = !value.isEmpty(); break;
                case "path": path = value; break;
                case "max-age":
                    try { maxAge = Long.parseLong(value); }
                    catch (NumberFormatException ignored) { }
                    break;
                default: break;
            }
        }

        String lowerName = r.name.toLowerCase(Locale.ROOT);
        if (lowerName.startsWith("__host-")
                && (!secure || hasDomain || !"/".equals(path))) {
            r.severe = true;
            r.weaknesses.add("prefixo __Host- sem cumprir as regras (exige Secure, Path=/ e sem Domain) — o navegador descarta o cookie");
        } else if (lowerName.startsWith("__secure-") && !secure) {
            r.severe = true;
            r.weaknesses.add("prefixo __Secure- sem a flag Secure — o navegador descarta o cookie");
        }
        if ("none".equals(sameSite) && !secure) {
            r.severe = true;
            r.weaknesses.add("SameSite=None sem Secure (cookie cross-site sem TLS; navegadores atuais rejeitam)");
        } else if ("none".equals(sameSite)) {
            r.weaknesses.add("SameSite=None (cookie enviado em requisições de outros sites — confira se é intencional)");
        }
        if (!secure) r.weaknesses.add("sem Secure");
        if (!httpOnly) r.weaknesses.add("sem HttpOnly");
        if (sameSite == null) r.weaknesses.add("sem SameSite");
        if (maxAge > 400L * 24 * 3600) {
            r.weaknesses.add("validade maior que 400 dias (Max-Age=" + maxAge + "s)");
        }
        return r;
    }
}
