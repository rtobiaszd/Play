package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Diversidade dos servidores NS — v0.55.0.
 *
 * Ter 2+ NS não adianta se todos moram sob o mesmo domínio-pai
 * (ns1/ns2.provedor.com): queda, erro de configuração ou
 * comprometimento desse provedor derruba a delegação inteira de
 * uma vez — site e e-mail somem juntos, e não há segundo caminho
 * de resolução. NS duplicado na resposta também não conta como
 * redundância. Só leitura dos registros já coletados.
 */
public final class NsPolicy {

    public static final class Result {
        public int distinct;
        public String parent;
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private NsPolicy() { }

    public static Result evaluate(List<String> nsRecords) {
        Result r = new Result();
        if (nsRecords == null) return r;
        Set<String> names = new LinkedHashSet<>();
        for (String raw : nsRecords) {
            if (raw == null) continue;
            String name = raw.trim().toLowerCase(Locale.ROOT);
            if (name.endsWith(".")) name = name.substring(0, name.length() - 1);
            if (!name.isEmpty()) names.add(name);
        }
        r.distinct = names.size();
        if (names.size() < 2) return r; // 0/1 NS já acusado à parte
        Set<String> parents = new LinkedHashSet<>();
        for (String name : names) parents.add(parentDomain(name));
        if (parents.size() == 1) {
            r.parent = parents.iterator().next();
            r.weaknesses.add("todos os " + names.size()
                    + " NS estão sob o mesmo domínio-pai (" + r.parent
                    + "): um único provedor responde pela delegação "
                    + "inteira, sem segundo caminho de resolução");
        }
        return r;
    }

    /** Últimos dois rótulos (ns1.provedor.com -> provedor.com). */
    static String parentDomain(String host) {
        String[] parts = host.split("\\.");
        if (parts.length <= 2) return host;
        // Sufixos públicos de dois níveis comuns (com.br, co.uk...):
        // o pai real tem três rótulos.
        String last2 = parts[parts.length - 2] + "." + parts[parts.length - 1];
        if (last2.matches("(com|net|org|gov|edu|co|ac)\\.[a-z]{2}")
                && parts.length >= 3) {
            return parts[parts.length - 3] + "." + last2;
        }
        return last2;
    }
}
