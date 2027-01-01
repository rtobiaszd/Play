package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Anti-clickjacking fraco — v0.24.0.
 *
 * Ter X-Frame-Options ou CSP frame-ancestors não basta: ALLOWALL,
 * ALLOW-FROM (obsoleto, ignorado pelos navegadores atuais) e valor
 * inválido deixam qualquer site embutir a página num iframe invisível
 * e capturar cliques da vítima logada (clickjacking). Na CSP,
 * frame-ancestors * ou http: abre o mesmo caminho — e a CSP tem
 * precedência sobre o X-Frame-Options nos navegadores modernos, então
 * frame-ancestors aberto anula até um DENY. Análise só sobre os
 * headers já recebidos: nenhuma sonda nova.
 */
public final class FramePolicy {

    public static final class Result {
        public final List<String> weaknesses = new ArrayList<>();
        public boolean present; // alguma proteção declarada
        public boolean open;    // qualquer site pode embutir
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private FramePolicy() { }

    public static Result evaluate(String xFrameOptions, String csp) {
        Result r = new Result();
        List<String> ancestors = frameAncestors(csp);
        if (ancestors != null) {
            r.present = true;
            for (String t : ancestors) {
                if (t.equals("*")) {
                    r.open = true;
                    r.weaknesses.add("CSP frame-ancestors * (qualquer site pode embutir a página; a CSP tem precedência sobre o X-Frame-Options)");
                } else if (t.equals("http:") || t.startsWith("http://")) {
                    r.weaknesses.add("CSP frame-ancestors aceita http: (página sem TLS pode embutir e capturar cliques)");
                } else if (t.equals("data:") || t.equals("blob:")) {
                    r.weaknesses.add("CSP frame-ancestors aceita " + t + " (origem sem dono pode embutir a página)");
                }
            }
            return r;
        }
        if (xFrameOptions == null || xFrameOptions.trim().isEmpty()) return r;
        r.present = true;
        String v = xFrameOptions.trim().toUpperCase(Locale.ROOT);
        if (v.equals("DENY") || v.equals("SAMEORIGIN")) return r;
        if (v.startsWith("ALLOWALL")) {
            r.open = true;
            r.weaknesses.add("X-Frame-Options: ALLOWALL (qualquer site pode embutir a página)");
        } else if (v.startsWith("ALLOW-FROM")) {
            r.weaknesses.add("X-Frame-Options: ALLOW-FROM é obsoleto e ignorado pelos navegadores atuais (proteção não aplicada)");
        } else {
            r.weaknesses.add("X-Frame-Options com valor inválido \"" + xFrameOptions.trim()
                    + "\" (navegador ignora o header)");
        }
        return r;
    }

    /** Tokens de frame-ancestors, ou null se a diretiva não existe. */
    private static List<String> frameAncestors(String csp) {
        if (csp == null) return null;
        for (String directive : csp.split(";")) {
            String[] tokens = directive.trim().toLowerCase(Locale.ROOT).split("\\s+");
            if (tokens.length > 0 && tokens[0].equals("frame-ancestors")) {
                List<String> out = new ArrayList<>();
                for (int i = 1; i < tokens.length; i++) out.add(tokens[i]);
                return out;
            }
        }
        return null;
    }
}
