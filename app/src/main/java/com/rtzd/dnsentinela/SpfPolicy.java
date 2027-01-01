package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * SPF presente mas quebrado (permerror) — v0.37.0.
 *
 * Ter TXT v=spf1 não basta: dois registros SPF no mesmo domínio, ou
 * mais de 10 mecanismos que exigem consulta DNS (include/a/mx/ptr/
 * exists/redirect, RFC 7208 §4.6.4), fazem o provedor retornar
 * permerror e tratar o domínio como se não tivesse SPF — e-mail
 * falsificado passa e o legítimo pode cair. A contagem aqui é o piso:
 * cada include expande p/ mais consultas no registro incluído.
 * ptr é obsoleto/lento e redirect junto de all é ignorado.
 * Só leitura dos TXT já consultados; +all/?all/~all já são acusados
 * à parte e não se repetem aqui.
 */
public final class SpfPolicy {

    public static final class Result {
        public boolean present;
        public boolean severe;
        public int lookups;
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private SpfPolicy() { }

    private static boolean needsLookup(String mech) {
        return mech.equals("include") || mech.equals("a")
                || mech.equals("mx") || mech.equals("ptr")
                || mech.equals("exists") || mech.equals("redirect");
    }

    public static Result evaluate(List<String> records) {
        Result r = new Result();
        if (records == null || records.isEmpty()) return r;
        r.present = true;
        if (records.size() > 1) {
            r.severe = true;
            r.weaknesses.add(records.size() + " registros SPF no mesmo"
                    + " domínio (permerror: o provedor ignora todos;"
                    + " deixe um só)");
        }
        boolean hasAll = false, hasRedirect = false, hasPtr = false;
        for (String record : records) {
            for (String token : record.trim().split("\\s+")) {
                String t = token.toLowerCase(Locale.ROOT);
                if (t.startsWith("+") || t.startsWith("-")
                        || t.startsWith("~") || t.startsWith("?")) {
                    t = t.substring(1);
                }
                int cut = t.length();
                int colon = t.indexOf(':');
                int slash = t.indexOf('/');
                int eq = t.indexOf('=');
                if (colon >= 0) cut = Math.min(cut, colon);
                if (slash >= 0) cut = Math.min(cut, slash);
                if (eq >= 0) cut = Math.min(cut, eq);
                String mech = t.substring(0, cut);
                if (needsLookup(mech)) r.lookups++;
                if (mech.equals("all")) hasAll = true;
                if (mech.equals("redirect")) hasRedirect = true;
                if (mech.equals("ptr")) hasPtr = true;
            }
        }
        if (r.lookups > 10) {
            r.severe = true;
            r.weaknesses.add(r.lookups + " mecanismos com consulta DNS"
                    + " (limite 10 da RFC 7208, sem contar o que cada"
                    + " include expande: permerror, SPF ignorado)");
        } else if (r.lookups >= 8) {
            r.weaknesses.add(r.lookups + " mecanismos com consulta DNS"
                    + " (perto do limite de 10; cada include ainda"
                    + " expande p/ mais consultas e pode estourar)");
        }
        if (hasPtr) {
            r.weaknesses.add("mecanismo ptr obsoleto (lento, pouco"
                    + " confiável e desaconselhado pela RFC 7208;"
                    + " troque por ip4/ip6/include)");
        }
        if (hasRedirect && hasAll) {
            r.weaknesses.add("redirect junto de all (o redirect é"
                    + " ignorado quando há all: a política que vale"
                    + " pode não ser a que você pensa)");
        }
        return r;
    }
}
