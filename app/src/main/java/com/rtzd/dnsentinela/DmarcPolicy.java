package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * DMARC forte no papel, parcial na prática — v0.36.0.
 *
 * p=reject não basta: pct=10 aplica a política a só 10% das mensagens
 * que falham (o resto é entregue como se fosse p=none); sp=none deixa
 * subdomínio sem política mesmo com o domínio principal em reject —
 * justamente o endereço que o falsificador usa (pagamentos.seudominio).
 * Valor de p/sp inválido faz o provedor ignorar o registro inteiro.
 * Só leitura do TXT já consultado; p=none/p=quarantine e falta de rua
 * já são acusados à parte e não se repetem aqui.
 */
public final class DmarcPolicy {

    public static final class Result {
        public boolean present;
        public boolean severe;
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private DmarcPolicy() { }

    private static int strength(String p) {
        if ("reject".equals(p)) return 2;
        if ("quarantine".equals(p)) return 1;
        if ("none".equals(p)) return 0;
        return -1;
    }

    public static Result evaluate(String record) {
        Result r = new Result();
        if (record == null || record.trim().isEmpty()) return r;
        r.present = true;
        Map<String, String> tags = new HashMap<>();
        for (String part : record.split(";")) {
            int eq = part.indexOf('=');
            if (eq <= 0) continue;
            tags.put(part.substring(0, eq).trim().toLowerCase(Locale.ROOT),
                    part.substring(eq + 1).trim().toLowerCase(Locale.ROOT));
        }
        String p = tags.get("p");
        if (p == null || strength(p) < 0) {
            r.severe = true;
            r.weaknesses.add("p=" + (p == null ? "(ausente)" : p)
                    + " inválido (provedor ignora o DMARC inteiro)");
            return r;
        }
        String pctRaw = tags.get("pct");
        if (pctRaw != null) {
            try {
                int pct = Integer.parseInt(pctRaw);
                if (pct < 0 || pct > 100) {
                    r.weaknesses.add("pct=" + pctRaw + " fora de 0–100"
                            + " (valor inválido, política imprevisível)");
                } else if (pct < 100 && strength(p) > 0) {
                    if (pct == 0) r.severe = true;
                    r.weaknesses.add("pct=" + pct + " (a política p=" + p
                            + " vale só p/ " + pct + "% das mensagens que"
                            + " falham; o resto é entregue)");
                }
            } catch (NumberFormatException e) {
                r.weaknesses.add("pct=" + pctRaw + " não numérico"
                        + " (valor inválido, política imprevisível)");
            }
        }
        String sp = tags.get("sp");
        if (sp != null) {
            if (strength(sp) < 0) {
                r.weaknesses.add("sp=" + sp + " inválido (subdomínios"
                        + " ficam sem política declarada)");
            } else if (strength(sp) < strength(p)) {
                if (strength(sp) == 0 && strength(p) == 2) r.severe = true;
                r.weaknesses.add("sp=" + sp + " mais fraco que p=" + p
                        + " (subdomínio falsificado passa: ex.:"
                        + " pagamentos.<domínio>)");
            }
        }
        return r;
    }
}
