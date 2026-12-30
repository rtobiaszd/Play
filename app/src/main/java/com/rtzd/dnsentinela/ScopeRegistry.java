package com.rtzd.dnsentinela;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Escopo autorizado registrado pelo usuário (v0.9.0).
 *
 * Antes de testar um domínio, o usuário registra quais domínios/IPs são
 * dele (ou têm permissão do responsável) e aceita o termo de
 * responsabilidade. O app só roda DNS/ataque em alvo dentro do escopo:
 * alvo fora da lista é recusado antes de qualquer sonda. Isso é a base
 * do produto para empresas testarem homologação: escopo + termo +
 * trilha de auditoria no relatório, sem liberar teste em terceiros.
 *
 * Lógica pura (sem Android) para ser testável isolada.
 * Entradas aceitas, separadas por vírgula/espaço/linha:
 *  - domínio: meudominio.com.br (cobre subdomínios: homolog.meudominio.com.br)
 *  - curinga: *.meudominio.com.br (só subdomínios)
 *  - IP exato: 203.0.113.10
 *  - CIDR IPv4: 203.0.113.0/24
 */
public final class ScopeRegistry {

    private ScopeRegistry() {}

    /** Normaliza uma entrada; devolve null se inválida. */
    public static String normalizeEntry(String raw) {
        if (raw == null) return null;
        String s = raw.trim().toLowerCase(Locale.ROOT);
        if (s.isEmpty()) return null;
        // Remove esquema/caminho/porta se o usuário colar uma URL.
        int scheme = s.indexOf("://");
        if (scheme >= 0) s = s.substring(scheme + 3);
        int slash = s.indexOf('/');
        boolean cidr = slash > 0 && isIpv4(s.substring(0, slash))
                && s.substring(slash + 1).matches("\\d{1,2}");
        if (slash >= 0 && !cidr) s = s.substring(0, slash);
        int colon = s.indexOf(':');
        if (colon >= 0 && !cidr) s = s.substring(0, colon);
        while (s.endsWith(".")) s = s.substring(0, s.length() - 1);
        if (s.isEmpty()) return null;

        if (cidr) {
            int prefix = Integer.parseInt(s.substring(s.indexOf('/') + 1));
            return prefix <= 32 ? s : null;
        }
        if (isIpv4(s)) return s;
        boolean wildcard = s.startsWith("*.");
        String domain = wildcard ? s.substring(2) : s;
        if (!isDomain(domain)) return null;
        return wildcard ? "*." + domain : domain;
    }

    /** Faz o parse do texto do campo de escopo, sem duplicatas, na ordem. */
    public static List<String> parse(String text) {
        Set<String> out = new LinkedHashSet<>();
        if (text != null) {
            for (String part : text.split("[,;\\s]+")) {
                String e = normalizeEntry(part);
                if (e != null) out.add(e);
            }
        }
        return new ArrayList<>(out);
    }

    public static String serialize(List<String> entries) {
        return String.join(", ", entries);
    }

    /**
     * O alvo está dentro do escopo registrado?
     * Domínio cobre ele mesmo e subdomínios; *.domínio cobre só
     * subdomínios; IP exato e CIDR cobrem IPs. Domínio nunca casa
     * com entrada de IP (e vice-versa): sem resolução, sem chute.
     */
    public static boolean isInScope(List<String> entries, String target) {
        String t = normalizeEntry(target);
        if (t == null || t.startsWith("*.") || t.contains("/")) return false;
        for (String e : entries) {
            if (e.equals(t)) return true;
            if (e.startsWith("*.")) {
                String base = e.substring(2);
                if (t.endsWith("." + base)) return true;
            } else if (e.contains("/")) {
                if (isIpv4(t) && inCidr(t, e)) return true;
            } else if (!isIpv4(e) && !isIpv4(t)) {
                if (t.endsWith("." + e)) return true;
            }
        }
        return false;
    }

    static boolean inCidr(String ip, String cidr) {
        int slash = cidr.indexOf('/');
        long base = ipv4ToLong(cidr.substring(0, slash));
        long addr = ipv4ToLong(ip);
        int prefix = Integer.parseInt(cidr.substring(slash + 1));
        if (prefix == 0) return true;
        long mask = (0xFFFFFFFFL << (32 - prefix)) & 0xFFFFFFFFL;
        return (base & mask) == (addr & mask);
    }

    static boolean isIpv4(String s) {
        String[] parts = s.split("\\.", -1);
        if (parts.length != 4) return false;
        for (String p : parts) {
            if (p.isEmpty() || p.length() > 3) return false;
            for (char c : p.toCharArray()) if (!Character.isDigit(c)) return false;
            if (Integer.parseInt(p) > 255) return false;
        }
        return true;
    }

    private static long ipv4ToLong(String ip) {
        long v = 0;
        for (String p : ip.split("\\.")) v = (v << 8) | Long.parseLong(p);
        return v;
    }

    private static boolean isDomain(String s) {
        if (!s.contains(".") || s.length() > 253) return false;
        for (String label : s.split("\\.", -1)) {
            if (label.isEmpty() || label.length() > 63) return false;
            if (label.startsWith("-") || label.endsWith("-")) return false;
            for (char c : label.toCharArray()) {
                if (!(Character.isLetterOrDigit(c) || c == '-')) return false;
            }
        }
        // TLD só com letras (evita aceitar IP malformado como domínio).
        String tld = s.substring(s.lastIndexOf('.') + 1);
        for (char c : tld.toCharArray()) if (!Character.isLetter(c)) return false;
        return tld.length() >= 2;
    }

    /** Linha de trilha de auditoria p/ relatório. */
    public static String auditSection(List<String> entries, long termAcceptedAtMs,
                                      String target) {
        StringBuilder sb = new StringBuilder();
        sb.append("\n\n## Escopo e autorização (trilha de auditoria)\n");
        sb.append("- Alvo testado: ").append(target).append("\n");
        sb.append("- Escopo registrado pelo usuário: ")
          .append(entries.isEmpty() ? "(rede local do próprio Wi-Fi)" : serialize(entries))
          .append("\n");
        if (termAcceptedAtMs > 0) {
            sb.append("- Termo de responsabilidade aceito em ")
              .append(new SimpleDateFormat("dd/MM/yyyy HH:mm", Locale.forLanguageTag("pt-BR"))
                      .format(new Date(termAcceptedAtMs)))
              .append(" (registrado só neste aparelho)\n");
        }
        sb.append("- Testes não destrutivos, com prova segura; nenhum dado de "
                + "terceiros foi acessado, extraído ou alterado.\n");
        return sb.toString();
    }
}
