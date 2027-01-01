package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * CORP/COEP fracos — v0.28.0.
 *
 * Cross-Origin-Resource-Policy: cross-origin declara que qualquer site
 * pode embutir/carregar este recurso (imagens, scripts, respostas) sem
 * bloqueio — facilita vazamento por embutimento e ataques Spectre-like
 * de leitura cruzada quando o recurso é sensível. Cross-Origin-Embedder-
 * Policy com valor inválido é ignorado pelo navegador (a intenção de
 * isolamento cross-origin não vale). Só leitura dos headers já
 * recebidos, nenhuma sonda nova. Ausência NÃO é acusada: sem COEP/CORP
 * o padrão já não concede isolamento, mas também não é declaração fraca.
 * COEP: unsafe-none explícito é o padrão e não é acusado sozinho.
 */
public final class CrossOriginPolicy {

    public static final class Result {
        public boolean present;
        public boolean openToAll; // CORP: cross-origin
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private CrossOriginPolicy() { }

    public static Result evaluate(String corp, String coep) {
        Result r = new Result();
        if (corp != null && !corp.trim().isEmpty()) {
            r.present = true;
            String main = corp.trim().toLowerCase(Locale.ROOT).split(";")[0].trim();
            if ("cross-origin".equals(main)) {
                r.openToAll = true;
                r.weaknesses.add("Cross-Origin-Resource-Policy: cross-origin "
                        + "(qualquer site pode embutir/carregar este recurso)");
            } else if (!"same-origin".equals(main) && !"same-site".equals(main)) {
                r.weaknesses.add("Cross-Origin-Resource-Policy com valor inválido (\""
                        + corp.trim() + "\") — o navegador ignora");
            }
        }
        if (coep != null && !coep.trim().isEmpty()) {
            r.present = true;
            String main = coep.trim().toLowerCase(Locale.ROOT).split(";")[0].trim();
            if (!"require-corp".equals(main) && !"credentialless".equals(main)
                    && !"unsafe-none".equals(main)) {
                r.weaknesses.add("Cross-Origin-Embedder-Policy com valor inválido (\""
                        + coep.trim() + "\") — o navegador ignora e o isolamento não vale");
            }
        }
        return r;
    }
}
