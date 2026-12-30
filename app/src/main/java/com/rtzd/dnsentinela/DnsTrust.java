package com.rtzd.dnsentinela;

import java.util.Locale;

/**
 * Lógica pura (testável, sem Android/rede) de DANE/TLSA e BIMI (v0.14.0).
 *
 * TLSA (RFC 6698) amarra o certificado TLS ao DNS: quem valida DANE só
 * aceita o certificado cuja impressão digital está no registro — mas isso
 * só protege de verdade com DNSSEC, senão o registro pode ser forjado.
 * BIMI (logotipo verificado no e-mail) exige DMARC em quarentena/reject;
 * sem isso o logotipo simplesmente não é exibido pelos provedores.
 */
public final class DnsTrust {

    private DnsTrust() { }

    /** Host de um MX "10 mail.exemplo.com." -> "mail.exemplo.com" (ou null). */
    public static String mxHost(String mxRecord) {
        if (mxRecord == null) return null;
        String[] parts = mxRecord.trim().split("\\s+");
        String host = parts[parts.length - 1].trim().toLowerCase(Locale.ROOT);
        if (host.endsWith(".")) host = host.substring(0, host.length() - 1);
        if (host.isEmpty() || host.equals(".") || !host.contains(".")) return null;
        return host;
    }

    /**
     * TLSA "3 1 1 &lt;hex&gt;" -> {usage, selector, matchingType}, ou null se
     * malformado/fora das faixas da RFC 6698 (usage 0–3, selector 0–1,
     * matching 0–2, associação em hexadecimal).
     */
    public static int[] parseTlsa(String record) {
        if (record == null) return null;
        String[] p = record.trim().split("\\s+");
        if (p.length < 4) return null;
        try {
            int usage = Integer.parseInt(p[0]);
            int selector = Integer.parseInt(p[1]);
            int matching = Integer.parseInt(p[2]);
            if (usage < 0 || usage > 3 || selector < 0 || selector > 1
                    || matching < 0 || matching > 2) return null;
            StringBuilder hex = new StringBuilder();
            for (int i = 3; i < p.length; i++) hex.append(p[i]);
            if (hex.length() < 8 || hex.length() % 2 != 0
                    || !hex.toString().matches("[0-9a-fA-F]+")) return null;
            return new int[]{usage, selector, matching};
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** Rótulo pt-BR do uso do TLSA (certificate usage). */
    public static String tlsaUsageLabel(int usage) {
        switch (usage) {
            case 0: return "CA Constraint (0)";
            case 1: return "Service Certificate Constraint (1)";
            case 2: return "Trust Anchor Assertion (2)";
            case 3: return "Domain Issued Certificate / DANE-EE (3)";
            default: return "uso desconhecido (" + usage + ")";
        }
    }

    /** Valor de uma tag BIMI ("l", "a") ou null. Tags separadas por ';'. */
    public static String bimiTag(String record, String tag) {
        if (record == null || tag == null) return null;
        for (String part : record.split(";")) {
            String t = part.trim();
            int eq = t.indexOf('=');
            if (eq > 0 && t.substring(0, eq).trim().equalsIgnoreCase(tag)) {
                String v = t.substring(eq + 1).trim();
                return v.isEmpty() ? null : v;
            }
        }
        return null;
    }

    /** DMARC forte o bastante p/ BIMI ser exibido: p=quarantine ou p=reject. */
    public static boolean dmarcStrongForBimi(String dmarc) {
        if (dmarc == null) return false;
        String low = dmarc.toLowerCase(Locale.ROOT).replace(" ", "");
        return low.contains("p=quarantine") || low.contains("p=reject");
    }
}
