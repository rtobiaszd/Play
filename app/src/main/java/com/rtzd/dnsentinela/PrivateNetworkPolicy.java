package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Private Network Access (PNA) — v0.30.0.
 *
 * Access-Control-Allow-Private-Network: true é o opt-in que permite
 * a um site público alcançar, pelo navegador da vítima, um alvo em
 * rede privada/local (homologação, intranet, roteador). Combinado
 * com CORS que libera origem externa (refletida ou curinga), vira
 * ponte da internet p/ dentro da rede. Sozinho, sem origem externa
 * liberada, é só conferir a necessidade. Valor diferente de "true"
 * é ignorado pelo navegador. Só leitura do header já recebido na
 * sonda CORS — nenhuma requisição p/ rede privada é feita.
 */
public final class PrivateNetworkPolicy {

    public static final class Result {
        public boolean present;
        public boolean granted;          // valor "true" exato
        public boolean exposedToExternal; // granted + origem externa liberada no CORS
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private PrivateNetworkPolicy() { }

    public static Result evaluate(String allowPrivateNetwork, boolean externalOriginAllowed) {
        Result r = new Result();
        if (allowPrivateNetwork == null || allowPrivateNetwork.trim().isEmpty()) return r;
        r.present = true;
        String v = allowPrivateNetwork.trim().toLowerCase(Locale.ROOT);
        if (v.equals("true")) {
            r.granted = true;
            r.exposedToExternal = externalOriginAllowed;
            r.weaknesses.add(externalOriginAllowed
                    ? "Access-Control-Allow-Private-Network: true junto de CORS que libera origem externa — site público pode usar o navegador da vítima como ponte p/ este alvo em rede privada/local"
                    : "Access-Control-Allow-Private-Network: true — o alvo aceita ser alcançado a partir de site público pelo navegador; confira se esse acesso é mesmo necessário");
        } else {
            r.weaknesses.add("Access-Control-Allow-Private-Network: "
                    + allowPrivateNetwork.trim()
                    + " inválido (só \"true\" vale) — o navegador ignora o header");
        }
        return r;
    }
}
