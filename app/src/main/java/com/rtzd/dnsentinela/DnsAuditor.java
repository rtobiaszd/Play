package com.rtzd.dnsentinela;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Coleta de dados DNS de forma defensiva e não destrutiva.
 *
 * - Consultas públicas via DNS-over-HTTPS (dns.google/resolve, JSON):
 *   A, AAAA, NS, MX, TXT, SOA, CAA e o TXT de _dmarc.
 * - Teste opcional de "resolvedor aberto": uma única consulta DNS UDP
 *   comum (recursão desejada) ao servidor informado pelo usuário, para
 *   verificar se ele responde recursão para qualquer um. É a mesma
 *   consulta que qualquer cliente DNS faz — sem amplificação, sem flood.
 *
 * Nada aqui explora, força ou derruba serviço algum.
 */
public class DnsAuditor {

    public static class DnsData {
        public String domain;
        public final Map<String, List<String>> records = new LinkedHashMap<>();
        public boolean dnssecValidated;      // flag AD na resposta DoH
        public String dmarc;                 // conteúdo do TXT de _dmarc (ou null)
        public final Map<String,String> dkim = new LinkedHashMap<>(); // seletor -> TXT
        public String mtaSts;                // TXT de _mta-sts (ou null)
        public String tlsRpt;                // TXT de _smtp._tls (ou null)
        public final List<String> tlsaWeb = new ArrayList<>();      // TLSA _443._tcp
        public final Map<String,List<String>> tlsaMail = new LinkedHashMap<>(); // MX -> TLSA _25._tcp
        public String bimi;                  // TXT de default._bimi (ou null)
        public final Map<String,String> cnames = new LinkedHashMap<>(); // nome -> alvo CNAME
        public final Map<String,Boolean> cnameTargetResolves = new LinkedHashMap<>();
        public String wildcardProbe;         // subdomínio-sonda consultado
        public final List<String> wildcardAnswers = new ArrayList<>();
        public Boolean openResolver;         // null = não testado
        public String openResolverTarget;
        public final List<String> errors = new ArrayList<>();

        public List<String> get(String type) {
            List<String> v = records.get(type);
            return v == null ? new ArrayList<String>() : v;
        }
    }

    private static final String[] TYPES = {"A", "AAAA", "NS", "MX", "TXT", "SOA", "CAA"};

    /** Normaliza e valida um domínio digitado pelo usuário. Retorna null se inválido. */
    public static String sanitizeDomain(String raw) {
        if (raw == null) return null;
        String d = raw.trim().toLowerCase();
        d = d.replaceFirst("^https?://", "");
        int slash = d.indexOf('/');
        if (slash >= 0) d = d.substring(0, slash);
        int colon = d.indexOf(':');
        if (colon >= 0) d = d.substring(0, colon);
        if (d.endsWith(".")) d = d.substring(0, d.length() - 1);
        if (d.isEmpty() || d.length() > 253) return null;
        if (!d.matches("[a-z0-9]([a-z0-9\\-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9\\-]*[a-z0-9])?)+")) return null;
        return d;
    }

    /** Coleta todos os registros. Deve rodar fora da thread principal. */
    public DnsData collect(String domain, String resolverIpOrNull) {
        DnsData data = new DnsData();
        data.domain = domain;

        for (String type : TYPES) {
            try {
                JSONObject json = dohQuery(domain, type);
                if (json.optBoolean("AD", false)) data.dnssecValidated = true;
                data.records.put(type, parseAnswers(json));
            } catch (Exception e) {
                data.errors.add("Consulta " + type + " falhou: " + friendly(e));
            }
        }

        try {
            JSONObject json = dohQuery("_dmarc." + domain, "TXT");
            List<String> answers = parseAnswers(json);
            for (String a : answers) {
                String clean = a.replace("\"", "").trim();
                if (clean.toLowerCase().startsWith("v=dmarc1")) data.dmarc = clean;
            }
        } catch (Exception e) {
            data.errors.add("Consulta DMARC falhou: " + friendly(e));
        }

        // DKIM: seletores comuns (o seletor real é escolhido pelo provedor;
        // não achar nenhum aqui não prova ausência — a UI/relatório diz isso).
        for (String sel : new String[]{"default","google","selector1","selector2","k1","mail","dkim","s1","s2"}) {
            try {
                for (String a : parseAnswers(dohQuery(sel + "._domainkey." + domain, "TXT"))) {
                    String clean = a.replace("\"", "").trim();
                    if (clean.toLowerCase().contains("v=dkim1") || clean.toLowerCase().contains("p="))
                        data.dkim.put(sel, clean);
                }
            } catch (Exception e) { /* seletor inexistente é normal */ }
        }
        try {
            for (String a : parseAnswers(dohQuery("_mta-sts." + domain, "TXT"))) {
                String clean = a.replace("\"", "").trim();
                if (clean.toLowerCase().startsWith("v=stsv1")) data.mtaSts = clean;
            }
        } catch (Exception e) { data.errors.add("Consulta MTA-STS falhou: " + friendly(e)); }
        try {
            for (String a : parseAnswers(dohQuery("_smtp._tls." + domain, "TXT"))) {
                String clean = a.replace("\"", "").trim();
                if (clean.toLowerCase().startsWith("v=tlsrptv1")) data.tlsRpt = clean;
            }
        } catch (Exception e) { data.errors.add("Consulta TLS-RPT falhou: " + friendly(e)); }

        // DANE/TLSA: web (_443._tcp) e cada MX (_25._tcp.<host>, teto 3).
        try { data.tlsaWeb.addAll(parseAnswers(dohQuery("_443._tcp." + domain, "TLSA"))); }
        catch (Exception e) { /* sem TLSA é o comum */ }
        int mxChecked = 0;
        for (String mx : data.get("MX")) {
            String host = DnsTrust.mxHost(mx);
            if (host == null || mxChecked >= 3 || data.tlsaMail.containsKey(host)) continue;
            mxChecked++;
            try {
                List<String> t = parseAnswers(dohQuery("_25._tcp." + host, "TLSA"));
                if (!t.isEmpty()) data.tlsaMail.put(host, t);
            } catch (Exception e) { /* MX sem DANE é o comum */ }
        }
        // CNAME do domínio e do www + resolução do alvo (takeover).
        // Só consulta pública do alvo já publicado; nada é reivindicado.
        for (String name : new String[]{domain, "www." + domain}) {
            try {
                List<String> ans = parseAnswers(dohQuery(name, "CNAME"));
                if (ans.isEmpty()) continue;
                String target = DanglingCname.normalize(ans.get(0));
                if (target == null) continue;
                data.cnames.put(name, target);
                boolean resolves = !parseAnswers(dohQuery(target, "A")).isEmpty()
                        || !parseAnswers(dohQuery(target, "AAAA")).isEmpty();
                data.cnameTargetResolves.put(name, resolves);
            } catch (Exception e) { /* sem CNAME é o comum no ápice */ }
        }
        // DNS curinga: uma consulta A a subdomínio aleatório inexistente.
        // Se resolver, *.domínio existe (ver WildcardDns).
        try {
            data.wildcardProbe = "dnsentinela-sonda-"
                    + Long.toHexString(System.nanoTime()) + "." + domain;
            data.wildcardAnswers.addAll(parseAnswers(dohQuery(data.wildcardProbe, "A")));
        } catch (Exception e) { /* sonda sem resposta = sem curinga */ }
        try {
            for (String a : parseAnswers(dohQuery("default._bimi." + domain, "TXT"))) {
                String clean = a.replace("\"", "").trim();
                if (clean.toLowerCase().startsWith("v=bimi1")) data.bimi = clean;
            }
        } catch (Exception e) { /* sem BIMI é o comum */ }

        if (resolverIpOrNull != null && !resolverIpOrNull.trim().isEmpty()) {
            data.openResolverTarget = resolverIpOrNull.trim();
            try {
                data.openResolver = testOpenResolver(data.openResolverTarget);
            } catch (Exception e) {
                data.errors.add("Teste de resolvedor aberto falhou: " + friendly(e));
            }
        }
        return data;
    }

    private JSONObject dohQuery(String name, String type) throws Exception {
        String url = "https://dns.google/resolve?name="
                + URLEncoder.encode(name, "UTF-8") + "&type=" + type;
        HttpURLConnection conn = (HttpURLConnection) new URL(url).openConnection();
        conn.setConnectTimeout(8000);
        conn.setReadTimeout(8000);
        conn.setRequestProperty("Accept", "application/dns-json");
        conn.setRequestProperty("User-Agent", "DNSentinelaIA/0.1 (auditoria autorizada)");
        try {
            int code = conn.getResponseCode();
            if (code != 200) throw new Exception("HTTP " + code + " do serviço DoH");
            StringBuilder sb = new StringBuilder();
            BufferedReader br = new BufferedReader(
                    new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8));
            String line;
            while ((line = br.readLine()) != null) sb.append(line);
            br.close();
            return new JSONObject(sb.toString());
        } finally {
            conn.disconnect();
        }
    }

    private List<String> parseAnswers(JSONObject json) {
        List<String> out = new ArrayList<>();
        JSONArray answers = json.optJSONArray("Answer");
        if (answers == null) return out;
        for (int i = 0; i < answers.length(); i++) {
            JSONObject a = answers.optJSONObject(i);
            if (a != null) out.add(a.optString("data", "").trim());
        }
        return out;
    }

    /**
     * Uma consulta DNS UDP padrão (RD=1) perguntando por example.com.
     * Se o servidor responder com RA=1 e respostas, ele aceita recursão
     * de qualquer cliente = resolvedor aberto (risco de amplificação).
     */
    private boolean testOpenResolver(String ip) throws Exception {
        InetAddress addr = InetAddress.getByName(ip);
        byte[] query = buildDnsQuery("example.com");
        DatagramSocket socket = new DatagramSocket();
        try {
            socket.setSoTimeout(4000);
            socket.send(new DatagramPacket(query, query.length, addr, 53));
            byte[] buf = new byte[2048];
            DatagramPacket resp = new DatagramPacket(buf, buf.length);
            socket.receive(resp);
            byte[] d = resp.getData();
            if (resp.getLength() < 12) return false;
            boolean isResponse = (d[2] & 0x80) != 0;
            boolean recursionAvailable = (d[3] & 0x80) != 0;
            int answerCount = ((d[6] & 0xFF) << 8) | (d[7] & 0xFF);
            return isResponse && recursionAvailable && answerCount > 0;
        } finally {
            socket.close();
        }
    }

    private byte[] buildDnsQuery(String name) {
        // Cabeçalho: ID 0x1234, RD=1, QDCOUNT=1
        byte[] header = {0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
                         0x00, 0x00, 0x00, 0x00};
        String[] labels = name.split("\\.");
        int size = header.length + 1 + 4;
        for (String l : labels) size += 1 + l.length();
        byte[] q = new byte[size];
        System.arraycopy(header, 0, q, 0, header.length);
        int pos = header.length;
        for (String l : labels) {
            q[pos++] = (byte) l.length();
            for (char c : l.toCharArray()) q[pos++] = (byte) c;
        }
        q[pos++] = 0;              // fim do nome
        q[pos++] = 0; q[pos++] = 1; // QTYPE A
        q[pos++] = 0; q[pos] = 1;   // QCLASS IN
        return q;
    }

    private String friendly(Exception e) {
        String m = e.getMessage();
        if (m == null || m.isEmpty()) m = e.getClass().getSimpleName();
        return m;
    }
}
