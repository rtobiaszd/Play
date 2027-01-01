package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Headers de pinagem obsoletos — v0.51.0.
 *
 * Public-Key-Pins (HPKP) foi removido dos navegadores: pin errado
 * ou chave trocada sem backup trancava o visitante fora do site
 * pelo max-age inteiro, sem botão de desfazer. Expect-CT também
 * foi descontinuado (Certificate Transparency virou padrão).
 * Manter os dois hoje não protege: no cliente antigo pode
 * bloquear o próprio site, e report-uri esquecido continua
 * recebendo relatório de visitante. Só leitura dos headers já
 * recebidos — nenhum pin é testado nem relatório enviado.
 */
public final class DeprecatedPinPolicy {

    public static final class Result {
        public boolean present;
        public boolean severe;
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private static final Pattern MAX_AGE =
            Pattern.compile("max-age\\s*=\\s*\"?(\\d+)");
    private static final Pattern REPORT_URI =
            Pattern.compile("report-uri\\s*=\\s*\"?([^\";\\s]+)");

    private DeprecatedPinPolicy() { }

    public static Result evaluate(String pins, String pinsReportOnly,
                                  String expectCt) {
        Result r = new Result();
        if (present(pins)) {
            r.present = true;
            long maxAge = maxAge(pins);
            boolean sub = pins.toLowerCase(Locale.ROOT)
                    .contains("includesubdomains");
            r.weaknesses.add("Public-Key-Pins (HPKP) ainda publicado: "
                    + "header removido dos navegadores, pin errado "
                    + "tranca o visitante fora do site");
            if (maxAge >= 2592000L) {
                r.severe = true;
                r.weaknesses.add("max-age do HPKP de " + maxAge
                        + "s (30+ dias): bloqueio por pin errado dura "
                        + "esse prazo inteiro no cliente que honrar");
            }
            if (sub) {
                r.severe = true;
                r.weaknesses.add("HPKP com includeSubDomains: o pin "
                        + "vale p/ todos os subdomínios de uma vez");
            }
            reportUri(r, pins, "HPKP");
        }
        if (present(pinsReportOnly)) {
            r.present = true;
            r.weaknesses.add("Public-Key-Pins-Report-Only ainda "
                    + "publicado: monitoração de header removido, "
                    + "ninguém lê o relatório");
            reportUri(r, pinsReportOnly, "HPKP-Report-Only");
        }
        if (present(expectCt)) {
            r.present = true;
            r.weaknesses.add("Expect-CT ainda publicado: header "
                    + "descontinuado, Certificate Transparency já é "
                    + "padrão no navegador");
            reportUri(r, expectCt, "Expect-CT");
        }
        return r;
    }

    private static void reportUri(Result r, String value, String name) {
        Matcher m = REPORT_URI.matcher(value);
        if (m.find() && m.group(1).toLowerCase(Locale.ROOT)
                .startsWith("http://")) {
            r.severe = true;
            r.weaknesses.add(name + " com report-uri em http://: "
                    + "relatório do visitante trafega em claro");
        }
    }

    private static long maxAge(String value) {
        Matcher m = MAX_AGE.matcher(value);
        if (!m.find()) return -1;
        try {
            return Long.parseLong(m.group(1));
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static boolean present(String value) {
        return value != null && !value.trim().isEmpty();
    }
}
