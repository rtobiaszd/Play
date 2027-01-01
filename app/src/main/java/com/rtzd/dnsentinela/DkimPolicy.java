package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * DKIM publicado mas enfraquecido — v0.38.0.
 *
 * Chave presente não basta: t=y deixa o seletor em modo de teste
 * (verificadores não devem punir falha de assinatura), h=sha1 aceita
 * hash quebrado, k= diferente de rsa/ed25519 é ignorado por quem
 * verifica e g=* amplia a chave p/ qualquer endereço local.
 * Só leitura do TXT já consultado; p= vazio e chave curta já são
 * acusados à parte e não se repetem aqui.
 */
public final class DkimPolicy {

    public static final class Result {
        public boolean present;
        public boolean severe;
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private DkimPolicy() { }

    public static Result evaluate(String record) {
        Result r = new Result();
        if (record == null || record.trim().isEmpty()) return r;
        r.present = true;
        String v = null, k = null, h = null, t = null, g = null;
        boolean first = true;
        for (String part : record.split(";")) {
            String p = part.trim();
            if (p.isEmpty()) continue;
            int eq = p.indexOf('=');
            if (eq < 0) continue;
            String tag = p.substring(0, eq).trim().toLowerCase(Locale.ROOT);
            String val = p.substring(eq + 1).trim().toLowerCase(Locale.ROOT);
            if (tag.equals("v")) {
                v = val;
                if (!first) {
                    r.weaknesses.add("v=DKIM1 fora do início do registro"
                            + " (a RFC 6376 exige v como primeira tag;"
                            + " verificadores podem ignorar o seletor)");
                }
            } else if (tag.equals("k")) k = val;
            else if (tag.equals("h")) h = val;
            else if (tag.equals("t")) t = val;
            else if (tag.equals("g")) g = val;
            first = false;
        }
        if (v != null && !v.equals("dkim1")) {
            r.severe = true;
            r.weaknesses.add("v=" + v + " inválido (esperado DKIM1:"
                    + " o registro é ignorado na verificação)");
        }
        if (t != null) {
            for (String flag : t.split(":")) {
                if (flag.trim().equals("y")) {
                    r.severe = true;
                    r.weaknesses.add("t=y: seletor em modo de teste"
                            + " (falha de assinatura não é punida;"
                            + " remova o t=y ao sair da implantação)");
                }
            }
        }
        if (h != null) {
            boolean sha256 = false, sha1 = false;
            for (String alg : h.split(":")) {
                if (alg.trim().equals("sha256")) sha256 = true;
                if (alg.trim().equals("sha1")) sha1 = true;
            }
            if (sha1 && !sha256) {
                r.weaknesses.add("h=sha1 sem sha256 (hash quebrado:"
                        + " assinatura pode ser forjada por colisão;"
                        + " publique h=sha256 ou remova a tag h)");
            } else if (!sha1 && !sha256) {
                r.weaknesses.add("h=" + h + " sem sha256 conhecido"
                        + " (verificadores podem recusar a assinatura)");
            }
        }
        if (k != null && !k.equals("rsa") && !k.equals("ed25519")) {
            r.severe = true;
            r.weaknesses.add("k=" + k + " desconhecido (esperado rsa"
                    + " ou ed25519: a chave é ignorada na verificação)");
        }
        if (g != null && g.equals("*")) {
            r.weaknesses.add("g=* (a chave vale p/ qualquer endereço"
                    + " local do domínio, sem granularidade;"
                    + " restrinja ou remova a tag g)");
        }
        return r;
    }
}
