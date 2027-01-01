package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Alt-Svc anunciando alternativa fraca/externa — v0.46.0.
 *
 * O header Alt-Svc diz ao navegador "este mesmo conteúdo também
 * responde naquele protocolo/host/porta". Uso legítimo: anunciar
 * HTTP/3 (h3) na mesma origem. O risco: anunciar alternativa SEM
 * TLS (h2c, HTTP/2 em claro) a partir de uma origem HTTPS — um
 * rebaixamento que cliente/proxy mal configurado pode aceitar — ou
 * apontar o tráfego para um host externo que o dono não reconhece
 * (CDN esquecida, configuração herdada): quem controla aquele host
 * passa a responder pelo domínio. Só leitura do header já recebido
 * — nenhuma conexão é feita à alternativa anunciada.
 */
public final class AltSvcPolicy {

    public static final class Result {
        public boolean present;    // header veio
        public boolean cleartext;  // alternativa sem TLS anunciada
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private AltSvcPolicy() { }

    public static Result evaluate(String altSvc, String domain) {
        Result r = new Result();
        if (altSvc == null || altSvc.trim().isEmpty()) return r;
        String host = domain == null ? "" : domain.trim().toLowerCase(Locale.ROOT);
        r.present = true;
        for (String raw : altSvc.split(",")) {
            String entry = raw.trim();
            if (entry.isEmpty()) continue;
            String lower = entry.toLowerCase(Locale.ROOT);
            if (lower.equals("clear")) continue; // limpa alternativas: ok
            int eq = entry.indexOf('=');
            if (eq <= 0) {
                r.weaknesses.add("Alt-Svc: \"" + entry + "\" não segue o"
                        + " formato protocolo=\"host:porta\" e é ignorado"
                        + " pelo navegador");
                continue;
            }
            String proto = lower.substring(0, eq).trim();
            String authority = entry.substring(eq + 1).trim();
            int semi = authority.indexOf(';');
            if (semi >= 0) authority = authority.substring(0, semi).trim();
            authority = authority.replace("\"", "").trim();
            String altHost = authority;
            int colon = authority.lastIndexOf(':');
            if (colon >= 0) altHost = authority.substring(0, colon).trim();
            altHost = altHost.toLowerCase(Locale.ROOT);

            if (proto.equals("h2c") || proto.equals("http/1.1")
                    || proto.equals("http")) {
                r.cleartext = true;
                r.weaknesses.add("Alt-Svc anuncia " + proto + " (sem TLS)"
                        + " a partir de origem HTTPS: rebaixamento p/"
                        + " tráfego em claro que cliente/proxy mal"
                        + " configurado pode aceitar");
            }
            if (!altHost.isEmpty() && !host.isEmpty()
                    && !altHost.equals(host)
                    && !altHost.endsWith("." + host)) {
                r.weaknesses.add("Alt-Svc aponta o tráfego p/ host externo"
                        + " \"" + altHost + "\": quem controlar aquele"
                        + " host responde por este domínio — confirme se"
                        + " é CDN sua e se continua sob seu controle");
            }
        }
        return r;
    }
}
