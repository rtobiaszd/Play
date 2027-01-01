package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Header Origin-Agent-Cluster — v0.54.0.
 *
 * "?1" pede ao navegador isolar este origem num agent cluster
 * próprio (processo separado dos subdomínios irmãos): um XSS ou
 * subdomínio comprometido não compartilha memória/agentes com o
 * site principal. "?0" é o contrário declarado: o site abre mão
 * desse isolamento e volta a compartilhar cluster com os outros
 * subdomínios do mesmo site registrável — exatamente o vizinho
 * que um atacante compromete primeiro (blog, staging esquecido).
 * Valor fora de ?0/?1 é ignorado pelo navegador: configuração
 * pendurada. Só leitura do header já recebido, nenhuma sonda nova.
 */
public final class OriginClusterPolicy {

    public static final class Result {
        public boolean present;
        public boolean isolated;
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private OriginClusterPolicy() { }

    public static Result evaluate(String header) {
        Result r = new Result();
        if (header == null || header.trim().isEmpty()) return r;
        r.present = true;
        String value = header.trim().toLowerCase(Locale.ROOT);
        if (value.equals("?1")) {
            r.isolated = true;
            return r;
        }
        if (value.equals("?0")) {
            r.weaknesses.add("Origin-Agent-Cluster: ?0 abre mão do "
                    + "isolamento por origem: este site compartilha "
                    + "agent cluster/processo com os subdomínios "
                    + "irmãos, então um subdomínio comprometido "
                    + "(blog, staging esquecido) fica no mesmo "
                    + "processo do site principal");
            return r;
        }
        r.weaknesses.add("Origin-Agent-Cluster com valor inválido (\""
                + header.trim() + "\"): só ?0 ou ?1 são aceitos, o "
                + "navegador ignora o resto e o isolamento pretendido "
                + "não acontece");
        return r;
    }
}
