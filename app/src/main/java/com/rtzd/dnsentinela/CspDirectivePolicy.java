package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Diretivas CSP que não herdam de default-src — v0.34.0.
 *
 * base-uri e form-action NÃO caem para default-src: se não forem
 * declaradas, ficam sem restrição mesmo numa CSP aparentemente
 * fechada. Sem base-uri, um HTML injetado com <base href> muda o
 * destino de todos os links/scripts relativos; sem form-action,
 * formulário injetado/alterado envia os dados p/ site externo;
 * sem object-src 'none' (ou default-src 'none'), <object>/<embed>
 * continua sendo vetor legado. Só leitura do header já recebido —
 * nenhuma sonda nova, nenhum payload.
 */
public final class CspDirectivePolicy {

    public static final class Result {
        public boolean present;
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private CspDirectivePolicy() { }

    public static Result evaluate(String csp) {
        Result r = new Result();
        if (csp == null || csp.trim().isEmpty()) return r;
        r.present = true;
        List<String> base = null, form = null, object = null, def = null;
        for (String directive : csp.split(";")) {
            String[] tokens = directive.trim().toLowerCase(Locale.ROOT).split("\\s+");
            if (tokens.length == 0 || tokens[0].isEmpty()) continue;
            List<String> values = new ArrayList<>();
            for (int i = 1; i < tokens.length; i++) values.add(tokens[i]);
            switch (tokens[0]) {
                case "base-uri": base = values; break;
                case "form-action": form = values; break;
                case "object-src": object = values; break;
                case "default-src": def = values; break;
                default: break;
            }
        }
        if (base == null)
            r.weaknesses.add("sem base-uri (base-uri não herda de default-src:"
                    + " <base href> injetado muda links e scripts relativos)");
        else if (open(base))
            r.weaknesses.add("base-uri aberta (" + join(base) + ")");
        if (form == null)
            r.weaknesses.add("sem form-action (form-action não herda de"
                    + " default-src: formulário pode enviar dados p/ fora)");
        else if (open(form))
            r.weaknesses.add("form-action aberta (" + join(form) + ")");
        List<String> effectiveObject = object != null ? object : def;
        if (effectiveObject == null)
            r.weaknesses.add("sem object-src nem default-src"
                    + " (<object>/<embed> sem restrição)");
        else if (!effectiveObject.contains("'none'"))
            r.weaknesses.add("object-src efetivo sem 'none' (" + join(effectiveObject)
                    + ": <object>/<embed> ainda permitido)");
        return r;
    }

    private static boolean open(List<String> values) {
        return values.contains("*") || values.contains("http:")
                || values.contains("data:") || values.contains("blob:");
    }

    private static String join(List<String> values) {
        StringBuilder sb = new StringBuilder();
        for (String v : values) {
            if (sb.length() > 0) sb.append(' ');
            sb.append(v);
        }
        return sb.toString();
    }
}
