package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Accept-CH / Critical-CH — v0.52.0.
 *
 * Client Hints de alta entropia (modelo do aparelho, versão exata
 * do sistema, memória, rede, tela) são exatamente o material de
 * fingerprinting: combinados, identificam o visitante sem cookie.
 * Pedir poucos e com necessidade real é legítimo; pedir o pacote
 * inteiro — e ainda com Critical-CH, que força o navegador a
 * repetir a requisição já entregando os dados — coleta demais.
 * Só leitura dos headers já recebidos: nenhum hint é enviado.
 */
public final class ClientHintsPolicy {

    public static final class Result {
        public boolean present;
        public boolean severe;
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private static final Set<String> HIGH_ENTROPY = new HashSet<>();
    static {
        String[] hints = {
            "sec-ch-ua-model", "sec-ch-ua-platform-version",
            "sec-ch-ua-full-version", "sec-ch-ua-full-version-list",
            "sec-ch-ua-arch", "sec-ch-ua-bitness", "sec-ch-ua-wow64",
            "device-memory", "downlink", "ect", "rtt",
            "viewport-width", "width", "dpr", "sec-ch-prefers-color-scheme",
            "sec-ch-ua-form-factors", "save-data"
        };
        for (String h : hints) HIGH_ENTROPY.add(h);
    }

    private ClientHintsPolicy() { }

    public static Result evaluate(String acceptCh, String criticalCh) {
        Result r = new Result();
        Set<String> accept = parse(acceptCh);
        Set<String> critical = parse(criticalCh);
        if (accept.isEmpty() && critical.isEmpty()) return r;
        r.present = true;

        List<String> high = new ArrayList<>();
        for (String h : accept) if (HIGH_ENTROPY.contains(h)) high.add(h);
        List<String> highCritical = new ArrayList<>();
        for (String h : critical) if (HIGH_ENTROPY.contains(h)) highCritical.add(h);

        if (high.size() >= 4) {
            r.severe = true;
            r.weaknesses.add("Accept-CH pede " + high.size()
                    + " hints de alta entropia (" + String.join(", ", high)
                    + "): combinados, identificam o visitante sem cookie");
        } else if (!high.isEmpty()) {
            r.weaknesses.add("Accept-CH pede hint(s) de alta entropia: "
                    + String.join(", ", high)
                    + " (material de fingerprinting; confira a necessidade)");
        }
        if (!highCritical.isEmpty()) {
            r.severe = true;
            r.weaknesses.add("Critical-CH força repetir a requisição já "
                    + "entregando " + String.join(", ", highCritical)
                    + " antes de qualquer interação");
        }
        for (String h : critical) {
            if (!accept.contains(h)) {
                r.weaknesses.add("Critical-CH lista " + h
                        + " sem o mesmo hint no Accept-CH: o navegador "
                        + "ignora a exigência e a configuração está pendurada");
                break;
            }
        }
        return r;
    }

    private static Set<String> parse(String value) {
        Set<String> out = new java.util.LinkedHashSet<>();
        if (value == null) return out;
        for (String part : value.split(",")) {
            String h = part.trim().toLowerCase(Locale.ROOT);
            if (!h.isEmpty()) out.add(h);
        }
        return out;
    }
}
