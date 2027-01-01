package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Endpoints de relatório (Report-To / Reporting-Endpoints) — v0.47.0.
 *
 * Esses headers mandam o navegador enviar relatórios (CSP, NEL,
 * depreciações) para uma URL, com URL da página, IP e user-agent do
 * visitante. Uso legítimo: coletor próprio em https. O risco:
 * endpoint em http:// (relatórios em claro, e navegador pode
 * descartar), host externo que o dono não reconhece (serviço de
 * monitoramento esquecido continua recebendo dados dos visitantes)
 * ou header presente sem nenhuma URL válida (monitoração fingida:
 * ninguém recebe nada). Só leitura dos headers já recebidos —
 * nenhum relatório é enviado nem endpoint acessado.
 */
public final class ReportingPolicy {

    public static final class Result {
        public boolean present;    // algum header de relatório veio
        public boolean cleartext;  // endpoint http:// encontrado
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private static final Pattern URL =
            Pattern.compile("https?://[^\\s\"',}\\]]+");

    private ReportingPolicy() { }

    public static Result evaluate(String reportTo,
                                  String reportingEndpoints,
                                  String domain) {
        Result r = new Result();
        String host = domain == null ? ""
                : domain.trim().toLowerCase(Locale.ROOT);
        boolean any = false;
        int urls = 0;
        for (String header : new String[]{reportTo, reportingEndpoints}) {
            if (header == null || header.trim().isEmpty()) continue;
            any = true;
            Matcher m = URL.matcher(header);
            while (m.find()) {
                urls++;
                String url = m.group();
                String lower = url.toLowerCase(Locale.ROOT);
                String urlHost = lower.replaceFirst("^https?://", "");
                int cut = urlHost.length();
                for (char c : new char[]{'/', ':', '?', '#'}) {
                    int i = urlHost.indexOf(c);
                    if (i >= 0 && i < cut) cut = i;
                }
                urlHost = urlHost.substring(0, cut);
                if (lower.startsWith("http://")) {
                    r.cleartext = true;
                    r.weaknesses.add("endpoint de relatório em http:// ("
                            + urlHost + "): relatórios com URL/IP/"
                            + "user-agent do visitante em claro, e o"
                            + " navegador pode descartá-los");
                } else if (!host.isEmpty() && !urlHost.equals(host)
                        && !urlHost.endsWith("." + host)) {
                    r.weaknesses.add("relatórios do navegador vão p/ host"
                            + " externo \"" + urlHost + "\": confirme se"
                            + " é seu serviço de monitoramento atual —"
                            + " ele recebe URL/IP/user-agent dos"
                            + " visitantes");
                }
            }
        }
        r.present = any;
        if (any && urls == 0) {
            r.weaknesses.add("header de relatório presente sem nenhuma"
                    + " URL válida: ninguém recebe os relatórios"
                    + " (monitoração que não monitora)");
        }
        return r;
    }
}
