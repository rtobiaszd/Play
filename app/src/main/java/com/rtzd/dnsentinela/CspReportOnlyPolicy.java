package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * CSP só em modo de relatório — v0.33.0.
 *
 * Content-Security-Policy-Report-Only NÃO bloqueia nada: o
 * navegador só observa e (se houver report-uri/report-to) avisa
 * violações. É o modo certo p/ testar uma política nova antes de
 * endurecer, mas se ele é a ÚNICA CSP da página, o site parece
 * protegido contra XSS/clickjacking sem estar — script injetado
 * executa igual, frame-ancestors em report-only também não
 * impede embutir a página.
 *
 * Com uma CSP que bloqueia (Content-Security-Policy) ao lado, o
 * report-only é encenação legítima da próxima política e não é
 * acusado. Só leitura dos headers já recebidos — nenhuma sonda
 * nova, nenhum payload.
 */
public final class CspReportOnlyPolicy {

    public static final class Result {
        public boolean present;        // veio o header Report-Only
        public boolean onlyReportOnly; // sem CSP que bloqueia ao lado
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private CspReportOnlyPolicy() { }

    public static Result evaluate(String enforcing, String reportOnly) {
        Result r = new Result();
        if (reportOnly == null || reportOnly.trim().isEmpty()) return r;
        r.present = true;
        boolean hasEnforcing = enforcing != null
                && !enforcing.trim().isEmpty();
        if (hasEnforcing) return r; // encenação ao lado da que bloqueia
        r.onlyReportOnly = true;
        String v = reportOnly.toLowerCase(Locale.ROOT);
        boolean reports = v.contains("report-uri")
                || v.contains("report-to");
        r.weaknesses.add("só há Content-Security-Policy-Report-Only,"
                + " sem Content-Security-Policy: o navegador observa"
                + " mas não bloqueia script injetado nem embutimento"
                + (reports ? ""
                        : ", e sem report-uri/report-to nem o aviso"
                                + " de violação é enviado"));
        return r;
    }
}
