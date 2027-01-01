package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * CAA que parece proteger mas não restringe emissão — v0.35.0.
 *
 * Ter registro CAA não basta: só as tags issue/issuewild dizem quem
 * pode emitir certificado. Um CAA só com iodef (relato de violação)
 * deixa qualquer CA emitir; muitas CAs autorizadas diluem a trava;
 * sem iodef ninguém avisa quando uma emissão é recusada; tag
 * desconhecida com flag crítica (128) obriga a CA a recusar e pode
 * travar a renovação. issue ";" bloqueia toda emissão (fato, não
 * fraqueza). Só leitura dos registros já consultados.
 */
public final class CaaPolicy {

    public static final class Result {
        public boolean present;
        public boolean severe;
        public boolean blocksAll;
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private static final Pattern RECORD =
            Pattern.compile("^(\\d+)\\s+(\\S+)\\s+\"?([^\"]*)\"?$");

    private CaaPolicy() { }

    public static Result evaluate(List<String> records) {
        Result r = new Result();
        if (records == null || records.isEmpty()) return r;
        r.present = true;
        Set<String> issuers = new LinkedHashSet<>();
        boolean hasIssue = false, hasIodef = false;
        for (String raw : records) {
            if (raw == null) continue;
            Matcher m = RECORD.matcher(raw.trim());
            if (!m.matches()) {
                r.weaknesses.add("registro CAA ilegível (" + raw.trim() + ")");
                continue;
            }
            int flags;
            try { flags = Integer.parseInt(m.group(1)); }
            catch (NumberFormatException e) { flags = 0; }
            String tag = m.group(2).toLowerCase(Locale.ROOT);
            String value = m.group(3).trim().toLowerCase(Locale.ROOT);
            switch (tag) {
                case "issue":
                case "issuewild":
                    hasIssue = true;
                    if (value.equals(";")) r.blocksAll = true;
                    else if (!value.isEmpty())
                        issuers.add(value.split(";")[0].trim());
                    break;
                case "iodef":
                    hasIodef = true;
                    break;
                default:
                    if ((flags & 128) != 0)
                        r.weaknesses.add("tag CAA desconhecida com flag"
                                + " crítica (" + tag + ": a CA é obrigada"
                                + " a recusar, pode travar a renovação)");
                    break;
            }
        }
        if (!hasIssue) {
            r.severe = true;
            r.weaknesses.add(0, "CAA sem issue/issuewild (só relato:"
                    + " qualquer CA continua podendo emitir certificado)");
        }
        if (issuers.size() > 3)
            r.weaknesses.add(issuers.size() + " CAs autorizadas no CAA"
                    + " (trava diluída: basta uma emitir indevidamente)");
        if (!hasIodef && !r.blocksAll)
            r.weaknesses.add("sem iodef (ninguém é avisado quando uma"
                    + " emissão é recusada pelo CAA)");
        return r;
    }
}
