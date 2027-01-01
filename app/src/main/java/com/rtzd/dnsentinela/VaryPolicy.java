package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Vary: Origin em resposta CORS específica — v0.31.0.
 *
 * Quando Access-Control-Allow-Origin depende do Origin recebido
 * (origem refletida/específica, não curinga), a resposta precisa
 * declarar Vary: Origin. Sem isso, um cache compartilhado
 * (CDN/proxy) pode guardar a resposta gerada p/ uma origem e
 * entregá-la p/ outra — envenenamento de cache que libera a
 * origem errada ou quebra a legítima. Vary: * também protege
 * (resposta não reutilizável). Curinga (*) no CORS não depende
 * da origem, então não exige Vary. Só leitura dos headers já
 * recebidos na sonda CORS — nenhuma sonda nova.
 */
public final class VaryPolicy {

    public static final class Result {
        public boolean present;          // header Vary veio na resposta
        public boolean variesByOrigin;   // contém Origin ou *
        public boolean missingOrigin;    // CORS específico sem Vary: Origin
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private VaryPolicy() { }

    public static Result evaluate(String vary, boolean originSpecificCors) {
        Result r = new Result();
        if (vary != null && !vary.trim().isEmpty()) {
            r.present = true;
            for (String token : vary.split(",")) {
                String t = token.trim().toLowerCase(Locale.ROOT);
                if (t.equals("origin") || t.equals("*")) r.variesByOrigin = true;
            }
        }
        if (originSpecificCors && !r.variesByOrigin) {
            r.missingOrigin = true;
            r.weaknesses.add(r.present
                    ? "Vary: " + vary.trim() + " não inclui Origin, mas o CORS depende da origem recebida — cache compartilhado pode entregar a resposta de uma origem p/ outra"
                    : "sem Vary: Origin, mas o CORS depende da origem recebida — cache compartilhado pode entregar a resposta de uma origem p/ outra");
        }
        return r;
    }
}
