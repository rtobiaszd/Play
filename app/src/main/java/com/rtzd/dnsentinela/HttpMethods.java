package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Métodos HTTP anunciados pelo servidor (v0.20.0).
 *
 * O agente manda UMA requisição OPTIONS na página inicial e lê só o
 * header Allow (e Public, do IIS). Ele NUNCA envia TRACE, PUT, DELETE
 * ou CONNECT: a prova é o servidor declarar que aceita o método.
 *
 * Regras:
 * - CONNECT anunciado: o servidor pode virar proxy aberto p/ terceiros
 *   (ALTO) — método de proxy não tem uso legítimo num site comum.
 * - TRACE anunciado: ecoa a requisição de volta (XST); navegadores
 *   modernos bloqueiam, mas clientes antigos/scripts ainda abusam e
 *   nenhum site precisa dele (MÉDIO).
 * - PUT/DELETE/PATCH anunciados na raiz: escrita anunciada sem
 *   autenticação na sonda — pode ser API legítima, então é alerta p/
 *   conferir se exige login (BAIXO), não acusação.
 * - Só GET/HEAD/POST/OPTIONS: superfície normal, só fato registrado.
 * - Sem header Allow: inconclusivo, sem achado (muitos servidores
 *   simplesmente não anunciam).
 */
public final class HttpMethods {

    public static final class Result {
        public final List<String> methods = new ArrayList<>();
        public boolean connect;
        public boolean trace;
        public final List<String> writeMethods = new ArrayList<>();
        public boolean announced() { return !methods.isEmpty(); }
    }

    private HttpMethods() { }

    public static Result evaluate(String allow, String publicHeader) {
        Result r = new Result();
        Set<String> seen = new LinkedHashSet<>();
        collect(allow, seen);
        collect(publicHeader, seen);
        r.methods.addAll(seen);
        for (String m : r.methods) {
            if (m.equals("CONNECT")) r.connect = true;
            else if (m.equals("TRACE") || m.equals("TRACK")) r.trace = true;
            else if (m.equals("PUT") || m.equals("DELETE") || m.equals("PATCH"))
                r.writeMethods.add(m);
        }
        return r;
    }

    private static void collect(String header, Set<String> out) {
        if (header == null) return;
        for (String part : header.split(",")) {
            String m = part.trim().toUpperCase(Locale.ROOT);
            // Só tokens de método plausíveis; ignora lixo/espaços.
            if (m.matches("[A-Z][A-Z0-9_-]{1,19}")) out.add(m);
        }
    }
}
