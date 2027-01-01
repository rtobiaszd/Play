package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Cache compartilhado de resposta com cookie — v0.29.0.
 *
 * Se a página define cookie (sessão, preferência, login) e ao mesmo
 * tempo declara Cache-Control: public ou s-maxage, um CDN/proxy
 * compartilhado pode guardar essa resposta e entregá-la a outro
 * visitante — vazamento de página personalizada e, no pior caso,
 * de sessão. Diretiva numérica inválida (max-age=abc) é ignorada
 * pelo cache. Só leitura dos headers já recebidos, nenhuma sonda
 * nova. Ausência de Cache-Control NÃO é acusada (heurística do
 * navegador/CDN varia), e public sem cookie é legítimo (estático).
 */
public final class CachePolicy {

    public static final class Result {
        public boolean present;
        public boolean sharedWithCookie; // public/s-maxage + Set-Cookie
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private CachePolicy() { }

    public static Result evaluate(String cacheControl, boolean hasSetCookie) {
        Result r = new Result();
        if (cacheControl == null || cacheControl.trim().isEmpty()) return r;
        r.present = true;
        boolean isPublic = false, shared = false, noStore = false, isPrivate = false;
        for (String part : cacheControl.split(",")) {
            String d = part.trim().toLowerCase(Locale.ROOT);
            if (d.isEmpty()) continue;
            String name = d, value = null;
            int eq = d.indexOf('=');
            if (eq >= 0) { name = d.substring(0, eq).trim(); value = d.substring(eq + 1).trim(); }
            switch (name) {
                case "public": isPublic = true; break;
                case "private": isPrivate = true; break;
                case "no-store": noStore = true; break;
                case "s-maxage": shared = true; checkNumber(r, name, value); break;
                case "max-age": case "min-fresh": case "max-stale":
                case "stale-while-revalidate": case "stale-if-error":
                    checkNumber(r, name, value); break;
                default: break; // diretiva desconhecida/extensão: não acusa
            }
        }
        // no-store/private vencem: a resposta não deve ser guardada
        // em cache compartilhado mesmo se public/s-maxage aparecer.
        if (hasSetCookie && (isPublic || shared) && !noStore && !isPrivate) {
            r.sharedWithCookie = true;
            r.weaknesses.add("Cache-Control " + (isPublic ? "public" : "com s-maxage")
                    + " numa resposta que define cookie (Set-Cookie) — CDN/proxy "
                    + "compartilhado pode guardar e entregar esta página a outro visitante");
        }
        return r;
    }

    private static void checkNumber(Result r, String name, String value) {
        if (value == null) return;
        String v = value.replace("\"", "");
        try {
            if (Long.parseLong(v) < 0) throw new NumberFormatException();
        } catch (NumberFormatException e) {
            r.weaknesses.add("Cache-Control com " + name + "=" + value
                    + " inválido — o cache ignora a diretiva");
        }
    }
}
