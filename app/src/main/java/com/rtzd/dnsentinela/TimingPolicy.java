package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Timing-Allow-Origin aberto — v0.45.0.
 *
 * Sem este header, um site de terceiro só enxerga tempos grosseiros
 * dos recursos que embute. Com "Timing-Allow-Origin: *", qualquer
 * origem passa a ler os tempos detalhados (Resource Timing: DNS,
 * conexão, TLS, primeiro byte) e pode inferir por canal lateral se
 * um recurso existe, se veio do cache ou se a resposta foi maior —
 * útil p/ mapear comportamento sem ler o conteúdo. Lista fechada de
 * origens é o uso legítimo (CDN/monitoração própria). Só leitura do
 * header já recebido — nenhuma medição é feita contra o alvo.
 */
public final class TimingPolicy {

    public static final class Result {
        public boolean present;   // header veio
        public boolean open;      // curinga p/ qualquer origem
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private TimingPolicy() { }

    public static Result evaluate(String timingAllowOrigin) {
        Result r = new Result();
        if (timingAllowOrigin == null || timingAllowOrigin.trim().isEmpty()) {
            return r;
        }
        r.present = true;
        for (String raw : timingAllowOrigin.split(",")) {
            String token = raw.trim();
            String v = token.toLowerCase(Locale.ROOT);
            if (v.equals("*")) {
                r.open = true;
                r.weaknesses.add("Timing-Allow-Origin: * libera qualquer"
                        + " site a ler os tempos detalhados deste recurso"
                        + " (DNS/conexão/TLS/primeiro byte) e inferir por"
                        + " canal lateral existência, cache e tamanho da"
                        + " resposta sem ler o conteúdo");
            } else if (!v.startsWith("https://") && !v.startsWith("http://")) {
                r.weaknesses.add("Timing-Allow-Origin: " + token
                        + " não é uma origem válida (esperado"
                        + " https://dominio) e é ignorado pelo navegador");
            }
        }
        return r;
    }
}
