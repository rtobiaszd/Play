package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * HSTS fraco — v0.23.0.
 *
 * Ter o header Strict-Transport-Security não basta: max-age=0 (ou
 * ausente/inválido) desliga a proteção, max-age curto expira rápido e
 * sem includeSubDomains um subdomínio em HTTP continua sendo a porta
 * de rebaixamento (cookie de domínio pai, página falsa). Análise só
 * sobre o header já recebido: nenhuma sonda nova.
 */
public final class HstsPolicy {
    public static final long MIN_RECOMMENDED = 15552000L; // 180 dias

    public static final class Result {
        public final List<String> weaknesses = new ArrayList<>();
        public boolean present;
        public boolean disabled; // max-age ausente/inválido/0
        public long maxAge = -1;
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private HstsPolicy() { }

    public static Result evaluate(String hsts) {
        Result r = new Result();
        if (hsts == null || hsts.trim().isEmpty()) return r;
        r.present = true;
        boolean includeSub = false, preload = false;
        for (String part : hsts.split(";")) {
            String p = part.trim().toLowerCase(Locale.ROOT);
            if (p.startsWith("max-age")) {
                String v = p.substring("max-age".length()).replace("=", "").trim()
                        .replace("\"", "");
                try { r.maxAge = Long.parseLong(v); } catch (NumberFormatException e) { r.maxAge = -1; }
            } else if (p.equals("includesubdomains")) includeSub = true;
            else if (p.equals("preload")) preload = true;
        }
        if (r.maxAge <= 0) {
            r.disabled = true;
            r.weaknesses.add(r.maxAge == 0
                    ? "max-age=0 (HSTS desligado pelo próprio header)"
                    : "max-age ausente/inválido (navegador ignora o HSTS)");
            return r;
        }
        if (r.maxAge < MIN_RECOMMENDED)
            r.weaknesses.add("max-age=" + r.maxAge + "s (menos de 180 dias: a proteção expira e o rebaixamento volta)");
        if (!includeSub)
            r.weaknesses.add("sem includeSubDomains (subdomínio em HTTP continua exposto)");
        if (preload && (!includeSub || r.maxAge < 31536000L))
            r.weaknesses.add("preload declarado sem os requisitos (includeSubDomains + max-age>=31536000)");
        return r;
    }
}
