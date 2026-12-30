package com.rtzd.dnsentinela;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Identidade do servidor (v0.6.0): quais IPs atendem o domínio
 * (principal + secundários IPv4/IPv6, incluindo o alias www) e o
 * registro público do domínio via RDAP (o WHOIS moderno): registrador,
 * datas de registro/expiração, status e nameservers.
 *
 * Para quem já foi hackeado, isso responde perguntas práticas:
 * o domínio ainda é meu e está longe de vencer? Os IPs são do meu
 * provedor/CDN ou apontam para um servidor que não reconheço?
 * Há IP secundário esquecido atendendo o mesmo site sem as proteções?
 *
 * Só dados públicos: resolução DNS normal e consulta RDAP pública
 * (rdap.org redireciona para o registro oficial do TLD). Nenhum dado
 * pessoal de registrante é coletado/exibido — só registrador, datas,
 * status e nameservers, que são públicos por design.
 */
public class ServerIdentity {

    private static final int TIMEOUT_MS = 6000;

    /** Coleta fatos de identidade; nunca lança — falha vira fato explicando. */
    public static List<String> collect(String domain) {
        List<String> facts = new ArrayList<>();
        facts.addAll(resolveFacts(domain));
        // Alias www: só resolução DNS (não sonda o www), para revelar
        // IP secundário que atende o mesmo site.
        if (!domain.startsWith("www.")) {
            List<String> www = resolveIps("www." + domain);
            if (!www.isEmpty())
                facts.add("IPs do alias www." + domain + ": " + join(www)
                        + " (confira se são do mesmo provedor/CDN do domínio principal)");
        }
        facts.addAll(rdapFacts(domain));
        return facts;
    }

    static List<String> resolveFacts(String domain) {
        List<String> facts = new ArrayList<>();
        List<String> ips = resolveIps(domain);
        if (ips.isEmpty()) {
            facts.add("IPs do domínio: não foi possível resolver " + domain
                    + " neste aparelho/rede");
            return facts;
        }
        StringBuilder v4 = new StringBuilder(), v6 = new StringBuilder();
        for (String ip : ips) {
            StringBuilder sb = ip.contains(":") ? v6 : v4;
            if (sb.length() > 0) sb.append(", ");
            sb.append(ip);
        }
        if (v4.length() > 0) facts.add("IP(s) IPv4 de " + domain + ": " + v4
                + (ips.size() > 1 ? " — mais de um endereço atende o domínio (balanceamento/CDN ou IP secundário); todos devem ter a mesma proteção" : ""));
        if (v6.length() > 0) facts.add("IP(s) IPv6 de " + domain + ": " + v6);
        facts.add("Confira: esses IPs são do seu provedor de hospedagem/CDN? IP desconhecido pode ser resquício de migração ou apontamento alterado.");
        return facts;
    }

    static List<String> resolveIps(String host) {
        Set<String> out = new LinkedHashSet<>();
        try {
            for (InetAddress a : InetAddress.getAllByName(host))
                out.add(a.getHostAddress());
        } catch (Exception ignored) { /* sem resolução: lista vazia */ }
        return new ArrayList<>(out);
    }

    // ------------------------------------------------------------ RDAP/WHOIS
    static List<String> rdapFacts(String domain) {
        List<String> facts = new ArrayList<>();
        String json = fetchRdap(domain);
        if (json == null) {
            facts.add("WHOIS/RDAP: consulta pública não respondeu agora (registro do TLD pode não suportar RDAP) — confira o domínio no registrador");
            return facts;
        }
        List<String> parsed = parseRdap(json);
        if (parsed.isEmpty())
            facts.add("WHOIS/RDAP: resposta sem campos reconhecidos — confira o domínio no registrador");
        else
            facts.addAll(parsed);
        return facts;
    }

    private static String fetchRdap(String domain) {
        HttpURLConnection conn = null;
        try {
            conn = (HttpURLConnection) new URL(
                    "https://rdap.org/domain/" + domain).openConnection();
            conn.setConnectTimeout(TIMEOUT_MS);
            conn.setReadTimeout(TIMEOUT_MS);
            conn.setInstanceFollowRedirects(true);
            conn.setRequestProperty("Accept", "application/rdap+json");
            conn.setRequestProperty("User-Agent",
                    "DNSentinelaIA/0.6 (auditoria autorizada do proprio dominio)");
            if (conn.getResponseCode() != 200) return null;
            BufferedReader br = new BufferedReader(new InputStreamReader(
                    conn.getInputStream(), StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder();
            char[] buf = new char[4096];
            int n;
            while ((n = br.read(buf)) > 0 && sb.length() < 262144) sb.append(buf, 0, n);
            br.close();
            return sb.toString();
        } catch (Exception e) {
            return null;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    /**
     * Extrai só campos públicos e úteis do JSON RDAP (lógica pura,
     * testável): registrador, registro/expiração, status, nameservers.
     * Nenhum dado pessoal de registrante é extraído.
     */
    public static List<String> parseRdap(String json) {
        List<String> facts = new ArrayList<>();
        if (json == null) return facts;

        String registrar = registrarName(json);
        if (registrar != null)
            facts.add("WHOIS/RDAP — registrador: " + registrar);

        String registered = eventDate(json, "registration");
        String expires = eventDate(json, "expiration");
        String changed = eventDate(json, "last changed");
        if (registered != null)
            facts.add("WHOIS/RDAP — domínio registrado em " + dateOnly(registered));
        if (expires != null)
            facts.add("WHOIS/RDAP — expira em " + dateOnly(expires)
                    + " (domínio vencido pode ser tomado por terceiros: renove com antecedência e ative renovação automática)");
        if (changed != null)
            facts.add("WHOIS/RDAP — última alteração do registro em " + dateOnly(changed)
                    + " (alteração que você não fez merece investigação no registrador)");

        List<String> status = stringArray(json, "status");
        if (!status.isEmpty())
            facts.add("WHOIS/RDAP — status do domínio: " + join(status)
                    + (containsIgnoreCase(status, "clientTransferProhibited")
                        || containsIgnoreCase(status, "serverTransferProhibited")
                        ? " (trava de transferência ativa — bom)" : ""));

        List<String> ns = new ArrayList<>();
        Matcher m = Pattern.compile("\"ldhName\"\\s*:\\s*\"([^\"]+)\"").matcher(json);
        while (m.find()) {
            String name = m.group(1).toLowerCase(java.util.Locale.ROOT);
            if (!ns.contains(name)) ns.add(name);
        }
        if (!ns.isEmpty())
            facts.add("WHOIS/RDAP — nameservers do registro: " + join(ns)
                    + " (devem bater com os NS da auditoria de DNS; divergência indica delegação antiga ou alterada)");
        return facts;
    }

    /** Nome do registrador: entidade com papel "registrar", campo fn do vCard. */
    static String registrarName(String json) {
        int idx = json.indexOf("\"registrar\"");
        if (idx < 0) return null;
        // Procura o "fn" do vCard mais próximo antes/depois do papel,
        // dentro da mesma entidade (janela limitada p/ não pegar outro).
        int from = Math.max(0, idx - 2000);
        int to = Math.min(json.length(), idx + 2000);
        String window = json.substring(from, to);
        Matcher m = Pattern.compile(
                "\\[\\s*\"fn\"\\s*,\\s*\\{[^}]*\\}\\s*,\\s*\"text\"\\s*,\\s*\"([^\"]+)\"\\s*\\]")
                .matcher(window);
        String best = null;
        int bestDist = Integer.MAX_VALUE;
        while (m.find()) {
            int dist = Math.abs((from + m.start()) - idx);
            if (dist < bestDist) { bestDist = dist; best = m.group(1); }
        }
        return best;
    }

    static String eventDate(String json, String action) {
        Matcher m = Pattern.compile(
                "\"eventAction\"\\s*:\\s*\"" + Pattern.quote(action)
                        + "\"\\s*,\\s*\"eventDate\"\\s*:\\s*\"([^\"]+)\"")
                .matcher(json);
        if (m.find()) return m.group(1);
        // Ordem invertida (eventDate antes de eventAction) também ocorre.
        Matcher m2 = Pattern.compile(
                "\"eventDate\"\\s*:\\s*\"([^\"]+)\"\\s*,\\s*\"eventAction\"\\s*:\\s*\""
                        + Pattern.quote(action) + "\"")
                .matcher(json);
        return m2.find() ? m2.group(1) : null;
    }

    static List<String> stringArray(String json, String field) {
        List<String> out = new ArrayList<>();
        Matcher m = Pattern.compile(
                "\"" + Pattern.quote(field) + "\"\\s*:\\s*\\[([^\\]]*)\\]")
                .matcher(json);
        if (!m.find()) return out;
        Matcher s = Pattern.compile("\"([^\"]+)\"").matcher(m.group(1));
        while (s.find()) out.add(s.group(1));
        return out;
    }

    private static String dateOnly(String iso) {
        return iso.length() >= 10 ? iso.substring(0, 10) : iso;
    }

    private static boolean containsIgnoreCase(List<String> list, String value) {
        for (String s : list) if (s.equalsIgnoreCase(value)) return true;
        return false;
    }

    private static String join(List<String> items) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(items.get(i));
        }
        return sb.toString();
    }
}
