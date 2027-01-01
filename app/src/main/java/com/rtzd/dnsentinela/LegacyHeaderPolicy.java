package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Headers legados perigosos — v0.32.0.
 *
 * X-XSS-Protection é o filtro anti-XSS de navegadores antigos
 * (IE/Chrome velho): ligado ("1" ou "1; mode=block") ele pode ser
 * abusado p/ bloquear scripts legítimos e vazar informação, e a
 * recomendação atual é desligar ("0") e usar CSP. Valor inválido
 * é ignorado pelo navegador.
 *
 * X-Permitted-Cross-Domain-Policies controla o crossdomain.xml
 * (Flash/PDF legados): "all" libera qualquer domínio a ler dados
 * via cliente legado; "master-only"/"by-content-type"/"none"
 * restringem. Só leitura dos headers já recebidos — nenhuma
 * sonda nova, nenhum cliente legado executado.
 */
public final class LegacyHeaderPolicy {

    public static final class Result {
        public boolean present;     // algum dos dois headers veio
        public boolean open;        // cross-domain policies = all
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private LegacyHeaderPolicy() { }

    public static Result evaluate(String xssProtection, String crossDomain) {
        Result r = new Result();
        if (xssProtection != null && !xssProtection.trim().isEmpty()) {
            r.present = true;
            String v = xssProtection.trim().toLowerCase(Locale.ROOT)
                    .replace(" ", "");
            if (v.equals("1") || v.startsWith("1;")) {
                r.weaknesses.add("X-XSS-Protection: " + xssProtection.trim()
                        + " liga o filtro anti-XSS legado, que pode ser abusado"
                        + " p/ bloquear script legítimo e vazar informação"
                        + " (recomendado: 0, com CSP cuidando do XSS)");
            } else if (!v.equals("0")) {
                r.weaknesses.add("X-XSS-Protection: " + xssProtection.trim()
                        + " é valor inválido, ignorado pelo navegador"
                        + " (use 0 p/ desligar o filtro legado)");
            }
        }
        if (crossDomain != null && !crossDomain.trim().isEmpty()) {
            r.present = true;
            String v = crossDomain.trim().toLowerCase(Locale.ROOT);
            if (v.equals("all")) {
                r.open = true;
                r.weaknesses.add("X-Permitted-Cross-Domain-Policies: all"
                        + " libera qualquer domínio a ler dados via cliente"
                        + " legado (Flash/PDF crossdomain.xml)");
            } else if (!v.equals("none") && !v.equals("master-only")
                    && !v.equals("by-content-type")
                    && !v.equals("by-ftp-filename")) {
                r.weaknesses.add("X-Permitted-Cross-Domain-Policies: "
                        + crossDomain.trim()
                        + " é valor inválido, ignorado pelo cliente legado");
            }
        }
        return r;
    }
}
