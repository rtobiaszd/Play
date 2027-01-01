package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * CSP fraca — v0.22.0.
 *
 * Ter o header Content-Security-Policy não basta: se a diretiva que
 * governa scripts (script-src, ou default-src na ausência dela) aceita
 * 'unsafe-inline', 'unsafe-eval', curinga (*) ou esquemas genéricos
 * (data:/blob: p/ script), um XSS injetado continua executando — a
 * CSP vira enfeite. A análise é só sobre o header já recebido na
 * página inicial: nenhuma sonda nova, nenhum payload enviado.
 *
 * Nonce/hash presente mitiga 'unsafe-inline' (navegadores modernos
 * ignoram o unsafe-inline quando há nonce) — nesse caso não acusa.
 * 'strict-dynamic' também torna a lista de hosts irrelevante, mas não
 * salva unsafe-eval.
 */
public final class CspPolicy {

    public static final class Result {
        public final List<String> weaknesses = new ArrayList<>();
        public boolean present;
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private CspPolicy() { }

    public static Result evaluate(String csp) {
        Result r = new Result();
        if (csp == null || csp.trim().isEmpty()) return r;
        r.present = true;
        List<String> script = null, fallback = null;
        for (String directive : csp.split(";")) {
            String[] tokens = directive.trim().toLowerCase(Locale.ROOT).split("\\s+");
            if (tokens.length == 0 || tokens[0].isEmpty()) continue;
            List<String> values = new ArrayList<>();
            for (int i = 1; i < tokens.length; i++) values.add(tokens[i]);
            if (tokens[0].equals("script-src") || tokens[0].equals("script-src-elem"))
                script = values;
            else if (tokens[0].equals("default-src")) fallback = values;
        }
        List<String> src = script != null ? script : fallback;
        if (src == null) {
            r.weaknesses.add("sem script-src nem default-src (scripts sem restrição)");
            return r;
        }
        boolean nonceOrHash = false;
        for (String v : src)
            if (v.startsWith("'nonce-") || v.startsWith("'sha256-")
                    || v.startsWith("'sha384-") || v.startsWith("'sha512-"))
                nonceOrHash = true;
        if (src.contains("'unsafe-inline'") && !nonceOrHash)
            r.weaknesses.add("'unsafe-inline' em script (script embutido/injetado executa)");
        if (src.contains("'unsafe-eval'"))
            r.weaknesses.add("'unsafe-eval' em script (eval/new Function liberados)");
        if (src.contains("*"))
            r.weaknesses.add("curinga * em script (script de qualquer origem)");
        if (src.contains("data:") || src.contains("blob:"))
            r.weaknesses.add("data:/blob: em script (script embutido na URL/objeto)");
        if (src.contains("http:"))
            r.weaknesses.add("http: em script (script sem criptografia pode ser trocado na rede)");
        return r;
    }
}
