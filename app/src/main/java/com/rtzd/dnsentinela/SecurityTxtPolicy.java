package com.rtzd.dnsentinela;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Qualidade do /.well-known/security.txt (RFC 9116) — v0.43.0.
 *
 * Presença sozinha não basta: sem Contact ninguém sabe p/ onde
 * reportar a falha, com Expires vencido o pesquisador não sabe se
 * o canal ainda vale, e Contact só em http:// expõe o reporte.
 * A sonda é um GET no arquivo público; nenhum contato listado é
 * acessado. Resposta catch-all sem campo conhecido é inconclusiva.
 */
public final class SecurityTxtPolicy {

    private static final String[] KNOWN = {
        "contact", "expires", "encryption", "acknowledgments",
        "preferred-languages", "canonical", "policy", "hiring",
    };
    private static final long YEAR_MS = 366L * 24 * 3600 * 1000;

    public static final class Result {
        public boolean present;
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return present && !weaknesses.isEmpty(); }
    }

    private SecurityTxtPolicy() { }

    public static Result evaluate(String body, long nowMillis) {
        Result r = new Result();
        if (body == null) return r;
        List<String> contacts = new ArrayList<>();
        String expires = null;
        for (String raw : body.split("\\R")) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            int colon = line.indexOf(':');
            if (colon <= 0) continue;
            String field = line.substring(0, colon).trim()
                    .toLowerCase(Locale.ROOT);
            boolean known = false;
            for (String k : KNOWN) if (k.equals(field)) known = true;
            if (!known) continue;
            r.present = true;
            String value = line.substring(colon + 1).trim();
            if (field.equals("contact") && !value.isEmpty())
                contacts.add(value);
            if (field.equals("expires")) expires = value;
        }
        if (!r.present) return r;
        if (contacts.isEmpty()) {
            r.weaknesses.add("sem campo Contact (ninguém sabe p/ onde reportar)");
        } else {
            boolean safe = false;
            for (String c : contacts) {
                String v = c.toLowerCase(Locale.ROOT);
                if (v.startsWith("https://") || v.startsWith("mailto:"))
                    safe = true;
            }
            if (!safe)
                r.weaknesses.add("Contact só em canal inseguro (sem https:// nem mailto:)");
        }
        if (expires == null || expires.isEmpty()) {
            r.weaknesses.add("sem campo Expires (obrigatório na RFC 9116)");
        } else {
            try {
                long when = Instant.parse(expires).toEpochMilli();
                if (when < nowMillis)
                    r.weaknesses.add("Expires vencido (canal pode estar abandonado)");
                else if (when - nowMillis > YEAR_MS)
                    r.weaknesses.add("Expires a mais de 1 ano (RFC 9116 recomenda menos)");
            } catch (DateTimeParseException e) {
                r.weaknesses.add("Expires em formato inválido (esperado ISO 8601 UTC)");
            }
        }
        return r;
    }
}
