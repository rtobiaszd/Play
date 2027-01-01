package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;

/**
 * DNS curinga (*.domínio) — v0.39.0.
 *
 * Uma única consulta pública a um subdomínio aleatório que não deveria
 * existir: se ele resolve, existe registro curinga e QUALQUER nome sob
 * o domínio "existe" — login.<domínio> e afins apontam para algum
 * servidor, o que facilita phishing com subdomínio oficial e mascara
 * subdomínio pendurado (takeover). Pode ser intencional (SaaS
 * multi-tenant); por isso o achado é BAIXO e pede confirmação, não
 * remoção automática. Nenhum nome real é enumerado ou acessado.
 */
public final class WildcardDns {

    public static final class Result {
        public boolean present;
        public boolean alias; // curinga via CNAME p/ outro host
        public final List<String> answers = new ArrayList<>();
    }

    private WildcardDns() { }

    /** answers: dados da resposta A do subdomínio-sonda (vazio = NXDOMAIN/sem curinga). */
    public static Result evaluate(List<String> answers) {
        Result r = new Result();
        if (answers == null) return r;
        for (String a : answers) {
            if (a == null) continue;
            String v = a.trim();
            if (v.isEmpty()) continue;
            r.answers.add(v);
            if (!isIp(v)) r.alias = true;
        }
        r.present = !r.answers.isEmpty();
        return r;
    }

    static boolean isIp(String v) {
        if (v.matches("\\d{1,3}(\\.\\d{1,3}){3}")) return true;
        return v.contains(":") && v.matches("[0-9a-fA-F:]+");
    }
}
