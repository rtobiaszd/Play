package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Permissions-Policy / COOP fracos — v0.27.0.
 *
 * Permissions-Policy com recurso sensível liberado para "*" permite que
 * qualquer iframe embutido na página (anúncio, widget, integração
 * comprometida) peça câmera, microfone, geolocalização, pagamento etc.
 * em nome do site. Cross-Origin-Opener-Policy: unsafe-none explícito
 * mantém a janela acessível a páginas de outra origem que a abriram
 * (window.opener), facilitando tabnabbing; valor inválido é ignorado.
 * Só leitura dos headers já recebidos, nenhuma sonda nova. Ausência
 * dos headers NÃO é acusada (padrão do navegador já restringe).
 */
public final class FeaturePolicy {

    private static final String[] SENSITIVE = {
        "camera", "microphone", "geolocation", "payment", "usb",
        "serial", "bluetooth", "display-capture", "midi",
        "clipboard-read", "clipboard-write", "publickey-credentials-get"
    };

    public static final class Result {
        public boolean present;
        public boolean openToAll; // recurso sensível p/ "*"
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private FeaturePolicy() { }

    public static Result evaluate(String permissionsPolicy, String coop) {
        Result r = new Result();
        if (permissionsPolicy != null && !permissionsPolicy.trim().isEmpty()) {
            r.present = true;
            String p = permissionsPolicy.toLowerCase(Locale.ROOT);
            for (String feature : SENSITIVE) {
                // Formas: camera=* | camera=(*) | camera=(* "https://...")
                if (p.contains(feature + "=*") || p.contains(feature + "=(*")
                        || p.contains(feature + " =*") || p.contains(feature + " = (*")) {
                    r.openToAll = true;
                    r.weaknesses.add("Permissions-Policy libera " + feature
                            + " para qualquer origem (*)");
                }
            }
        }
        if (coop != null && !coop.trim().isEmpty()) {
            r.present = true;
            String v = coop.trim().toLowerCase(Locale.ROOT);
            // COOP pode vir com report-to: "same-origin; report-to=..."
            String main = v.split(";")[0].trim();
            if ("unsafe-none".equals(main)) {
                r.weaknesses.add("Cross-Origin-Opener-Policy: unsafe-none "
                        + "(janela acessível via window.opener por outra origem)");
            } else if (!"same-origin".equals(main)
                    && !"same-origin-allow-popups".equals(main)
                    && !"noopener-allow-popups".equals(main)) {
                r.weaknesses.add("Cross-Origin-Opener-Policy com valor inválido (\""
                        + coop.trim() + "\") — o navegador ignora");
            }
        }
        return r;
    }
}
