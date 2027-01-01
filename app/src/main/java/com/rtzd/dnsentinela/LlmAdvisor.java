package com.rtzd.dnsentinela;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * LLM plugável (opcional, desligado por padrão): pede um parecer em pt-BR a
 * um endpoint compatível com a API da OpenAI ({base}/chat/completions)
 * configurado pelo próprio usuário — pode ser um servidor local na rede dele
 * (Ollama/LM Studio) ou um provedor externo com a chave dele.
 *
 * Privacidade: só sai do aparelho o resumo dos achados (título, severidade,
 * evidência curta e correção) do alvo que o usuário autorizou, e somente
 * quando ele toca no botão. A chave fica só no aparelho (SharedPreferences)
 * e nunca entra no relatório. Sem configuração, nada muda: o motor local
 * heurístico segue sendo o padrão.
 */
public class LlmAdvisor {

    /** URL base normalizada (sem barra final); null se inválida/vazia. */
    public static String normalizeBaseUrl(String raw) {
        if (raw == null) return null;
        String s = raw.trim();
        while (s.endsWith("/")) s = s.substring(0, s.length() - 1);
        if (!(s.startsWith("https://") || s.startsWith("http://"))) return null;
        if (s.length() < 10 || s.contains(" ") || s.contains("\"")) return null;
        return s;
    }

    public static boolean isConfigured(String baseUrl, String model) {
        return normalizeBaseUrl(baseUrl) != null
                && model != null && !model.trim().isEmpty();
    }

    /** Prompt só com o resumo dos achados — sem fatos brutos nem segredos. */
    public static String buildPrompt(ScanResult r) {
        StringBuilder sb = new StringBuilder();
        sb.append("Você é um consultor de segurança defensiva. Abaixo, os achados de uma "
                + "auditoria autorizada (prova segura, sem exploração) feita pelo app "
                + "DNSentinela IA no sistema do próprio usuário.\n");
        sb.append("Tipo: ").append(r.kind).append(" · Alvo autorizado: ")
          .append(r.target).append(" · Score: ").append(r.score()).append("/100\n\n");
        List<Finding> sorted = r.sortedFindings();
        int shown = 0;
        for (Finding f : sorted) {
            if (f.severity == Finding.Severity.INFO) continue;
            if (++shown > 15) break;
            sb.append("- [").append(f.severityLabel()).append("] ").append(f.title).append('\n');
            if (f.detail != null && !f.detail.isEmpty())
                sb.append("  Evidência: ").append(truncate(f.detail, 220)).append('\n');
            if (f.fix != null && !f.fix.isEmpty())
                sb.append("  Correção sugerida: ").append(truncate(f.fix, 220)).append('\n');
        }
        if (shown == 0) sb.append("- Nenhum achado acionável; só fatos informativos.\n");
        sb.append("\nResponda em pt-BR, curto e direto, com: 1) o risco real em uma frase; "
                + "2) a ordem de correção (o que fechar primeiro e por quê); "
                + "3) um alerta se algum achado parecer falso positivo. "
                + "Não sugira exploração, invasão ou testes contra terceiros: "
                + "o foco é corrigir e retestar o sistema do usuário.");
        return sb.toString();
    }

    static String truncate(String s, int max) {
        String one = s.replaceAll("\\s+", " ").trim();
        return one.length() <= max ? one : one.substring(0, max) + "…";
    }

    public static String jsonEscape(String s) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        return sb.toString();
    }

    public static String requestBody(String model, String prompt) {
        return "{\"model\":\"" + jsonEscape(model.trim()) + "\",\"temperature\":0.2,"
                + "\"messages\":[{\"role\":\"user\",\"content\":\""
                + jsonEscape(prompt) + "\"}]}";
    }

    /** Extrai choices[0].message.content de uma resposta chat/completions. */
    public static String extractContent(String json) {
        if (json == null) return null;
        int i = json.indexOf("\"content\"");
        if (i < 0) return null;
        int colon = json.indexOf(':', i);
        if (colon < 0) return null;
        int start = json.indexOf('"', colon);
        if (start < 0) return null;
        StringBuilder sb = new StringBuilder();
        for (int p = start + 1; p < json.length(); p++) {
            char c = json.charAt(p);
            if (c == '\\' && p + 1 < json.length()) {
                char n = json.charAt(++p);
                switch (n) {
                    case 'n': sb.append('\n'); break;
                    case 'r': sb.append('\r'); break;
                    case 't': sb.append('\t'); break;
                    case 'u':
                        if (p + 4 < json.length()) {
                            try {
                                sb.append((char) Integer.parseInt(
                                        json.substring(p + 1, p + 5), 16));
                                p += 4;
                            } catch (NumberFormatException e) { /* ignora */ }
                        }
                        break;
                    default: sb.append(n);
                }
            } else if (c == '"') {
                String out = sb.toString().trim();
                return out.isEmpty() ? null : out;
            } else {
                sb.append(c);
            }
        }
        return null;
    }

    /** Chamada de rede (rodar fora da UI thread). Lança Exception com causa legível. */
    public static String advise(String baseUrl, String model, String apiKey,
                                ScanResult r) throws Exception {
        String base = normalizeBaseUrl(baseUrl);
        if (base == null || model == null || model.trim().isEmpty())
            throw new IllegalArgumentException(
                    "Configure a URL base (https://…) e o modelo do LLM.");
        HttpURLConnection conn =
                (HttpURLConnection) new URL(base + "/chat/completions").openConnection();
        conn.setRequestMethod("POST");
        conn.setConnectTimeout(15000);
        conn.setReadTimeout(60000);
        conn.setDoOutput(true);
        conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
        if (apiKey != null && !apiKey.trim().isEmpty())
            conn.setRequestProperty("Authorization", "Bearer " + apiKey.trim());
        byte[] body = requestBody(model, buildPrompt(r)).getBytes(StandardCharsets.UTF_8);
        try (OutputStream os = conn.getOutputStream()) { os.write(body); }
        int code = conn.getResponseCode();
        InputStream in = code >= 200 && code < 300
                ? conn.getInputStream() : conn.getErrorStream();
        StringBuilder sb = new StringBuilder();
        if (in != null) {
            try (BufferedReader br = new BufferedReader(
                    new InputStreamReader(in, StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) sb.append(line);
            }
        }
        if (code < 200 || code >= 300)
            throw new IllegalStateException("LLM respondeu HTTP " + code
                    + (sb.length() > 0 ? ": " + truncate(sb.toString(), 180) : ""));
        String content = extractContent(sb.toString());
        if (content == null)
            throw new IllegalStateException(
                    "Resposta do LLM sem texto reconhecível (formato inesperado).");
        return content;
    }

    /** Seção pronta p/ anexar ao relatório, com a origem declarada. */
    public static String reportSection(String model, String advice) {
        return "\n\n## 🤖 Parecer da IA externa (" + model.trim() + ")\n\n"
                + "_Gerado por LLM configurado pelo usuário a partir do resumo dos "
                + "achados; confira antes de agir — o motor local segue sendo a "
                + "fonte dos achados._\n\n" + advice.trim() + "\n";
    }
}
