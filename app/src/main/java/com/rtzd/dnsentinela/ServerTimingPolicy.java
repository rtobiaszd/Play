package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Server-Timing exposto — v0.49.0.
 *
 * O header Server-Timing publica p/ qualquer visitante a quebra
 * de tempos do backend (banco, cache, autenticação, upstream) e
 * descrições livres (desc=). Uso legítimo: uma métrica genérica
 * de total, ou métricas só em ambiente interno. O risco: mapa
 * gratuito da arquitetura interna — nomes de serviços/banco e
 * tempos por etapa dizem ao atacante onde o sistema gasta tempo
 * (e onde um gargalo/DoS de aplicação dói), e desc= descuidado
 * vaza hostname/IP interno. Só leitura do header já recebido —
 * nenhuma medição é feita.
 */
public final class ServerTimingPolicy {

    public static final class Result {
        public boolean present;
        public boolean severe;
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private static final String[] INTERNAL_HINTS = {
        "db", "sql", "mysql", "postgres", "mongo", "redis",
        "cache", "auth", "session", "upstream", "backend",
        "internal", "interno", "queue", "fila", "worker",
        "php", "node", "java", "python", "ruby", "go",
        "elastic", "kafka", "rabbit", "grpc", "api"
    };

    private static final Pattern IPV4 = Pattern.compile(
        "\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b");
    private static final Pattern INTERNAL_HOST = Pattern.compile(
        "(?i)\\b[a-z0-9-]+\\.(?:local|internal|intranet|lan|corp)\\b");

    private ServerTimingPolicy() { }

    public static Result evaluate(String serverTiming) {
        Result r = new Result();
        if (serverTiming == null || serverTiming.trim().isEmpty()) return r;
        r.present = true;
        List<String> metrics = splitMetrics(serverTiming);
        List<String> internal = new ArrayList<>();
        for (String metric : metrics) {
            String name = metric.split(";", 2)[0].trim()
                    .toLowerCase(Locale.ROOT);
            String desc = descOf(metric);
            String haystack = name + " " + desc.toLowerCase(Locale.ROOT);
            for (String hint : INTERNAL_HINTS) {
                if (hasToken(haystack, hint) && !internal.contains(name)) {
                    internal.add(name);
                    break;
                }
            }
            if (IPV4.matcher(desc).find()
                    || INTERNAL_HOST.matcher(desc).find()) {
                r.severe = true;
                r.weaknesses.add("desc= da métrica \"" + name
                        + "\" expõe endereço/host interno");
            }
        }
        if (!internal.isEmpty()) {
            r.weaknesses.add("métricas internas nomeadas p/ qualquer "
                    + "visitante: " + String.join(", ", internal)
                    + " (mapa da arquitetura e dos tempos por etapa)");
        } else if (metrics.size() >= 5) {
            r.weaknesses.add(metrics.size() + " métricas de backend "
                    + "publicadas: a quebra de tempos por etapa ajuda "
                    + "a achar o gargalo explorável");
        }
        return r;
    }

    /** Divide por vírgulas fora de aspas (desc= pode conter vírgula). */
    static List<String> splitMetrics(String value) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '"') quoted = !quoted;
            if (c == ',' && !quoted) {
                if (cur.toString().trim().length() > 0) out.add(cur.toString());
                cur.setLength(0);
            } else {
                cur.append(c);
            }
        }
        if (cur.toString().trim().length() > 0) out.add(cur.toString());
        return out;
    }

    private static String descOf(String metric) {
        for (String part : metric.split(";")) {
            String p = part.trim();
            if (p.toLowerCase(Locale.ROOT).startsWith("desc=")) {
                String v = p.substring(5).trim();
                if (v.length() >= 2 && v.startsWith("\"") && v.endsWith("\"")) {
                    v = v.substring(1, v.length() - 1);
                }
                return v;
            }
        }
        return "";
    }

    private static boolean hasToken(String haystack, String token) {
        for (String part : haystack.split("[^a-z0-9]+")) {
            if (part.equals(token)) return true;
        }
        return false;
    }
}
