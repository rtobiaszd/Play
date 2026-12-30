package com.rtzd.dnsentinela;

import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Histórico local de execuções + comparação antes/depois.
 *
 * Cada execução (DNS, rede local ou ataque controlado) é guardada só no
 * aparelho, com uma chave estável por achado. Na execução seguinte do mesmo
 * alvo, o app mostra o que FECHOU, o que CONTINUA ABERTO e o que é NOVO —
 * a prova de reteste de quem corrigiu e quer confirmar o fechamento.
 *
 * Lógica pura (sem Android), testável fora do aparelho. Nenhum dado sai do
 * dispositivo: a serialização é um texto simples p/ SharedPreferences.
 */
public class ScanHistory {

    public static final int MAX_ENTRIES = 30;

    /** Um achado resumido, como fica guardado no histórico. */
    public static class Item {
        public final String key;
        public final String title;
        public final Finding.Severity severity;

        public Item(String key, String title, Finding.Severity severity) {
            this.key = key;
            this.title = title;
            this.severity = severity;
        }
    }

    /** Uma execução guardada. */
    public static class Entry {
        public final String kind;
        public final String target;
        public final long timestamp;
        public final int score;
        public final List<Item> items = new ArrayList<>();

        public Entry(String kind, String target, long timestamp, int score) {
            this.kind = kind;
            this.target = target;
            this.timestamp = timestamp;
            this.score = score;
        }

        public int openCount() {
            int n = 0;
            for (Item i : items) if (i.severity != Finding.Severity.INFO) n++;
            return n;
        }
    }

    /** Resultado da comparação entre a execução anterior e a atual. */
    public static class Comparison {
        public final Entry previous;
        public final Entry current;
        public final List<Item> closed = new ArrayList<>();    // estava, sumiu
        public final List<Item> stillOpen = new ArrayList<>(); // estava, continua
        public final List<Item> newFindings = new ArrayList<>(); // apareceu agora

        Comparison(Entry previous, Entry current) {
            this.previous = previous;
            this.current = current;
        }

        public int scoreDelta() {
            return current.score - previous.score;
        }
    }

    /** Monta a entrada de histórico a partir de um resultado de scan. */
    public static Entry fromResult(ScanResult r, long timestamp) {
        Entry e = new Entry(r.kind, r.target, timestamp, r.score());
        Map<String, Item> byKey = new LinkedHashMap<>();
        for (Finding f : r.findings) {
            String key = keyFor(f);
            if (!byKey.containsKey(key))
                byKey.put(key, new Item(key, f.title, f.severity));
        }
        e.items.addAll(byKey.values());
        return e;
    }

    /**
     * Chave estável de um achado entre execuções: título normalizado
     * (sem acento/caixa), versões numéricas viram "#" (WordPress 6.4 e 6.5
     * são o mesmo achado), mas o identificador CVE é preservado — CVEs
     * diferentes são achados diferentes. A rota no título (ex.: "/.env")
     * diferencia exposições distintas.
     */
    public static String keyFor(Finding f) {
        String t = f.title == null ? "" : f.title;
        // Preserva CVE-AAAA-NNNN antes de apagar números.
        java.util.regex.Matcher m =
                java.util.regex.Pattern.compile("(?i)CVE-\\d{4}-\\d+").matcher(t);
        List<String> cves = new ArrayList<>();
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            cves.add(m.group().toUpperCase(Locale.ROOT));
            m.appendReplacement(sb, " CVE ");
        }
        m.appendTail(sb);
        String norm = Normalizer.normalize(sb.toString(), Normalizer.Form.NFD)
                .replaceAll("\\p{M}", "")
                .toLowerCase(Locale.ROOT)
                .replaceAll("\\d+(\\.\\d+)+", "#")   // versões: 6.4.2 -> #
                .replaceAll("\\b\\d+\\b", "#")       // números soltos (TLS 1, HTTP 200)
                .replaceAll("[^a-z0-9/#._-]+", " ")
                .replaceAll("\\s+", " ")
                .trim();
        if (!cves.isEmpty()) norm = norm + " " + String.join(" ", cves);
        return norm;
    }

    /** Compara a execução anterior com a atual (só achados não-INFO contam). */
    public static Comparison compare(Entry previous, Entry current) {
        Comparison c = new Comparison(previous, current);
        Map<String, Item> prev = actionable(previous);
        Map<String, Item> curr = actionable(current);
        for (Item i : prev.values()) {
            if (curr.containsKey(i.key)) c.stillOpen.add(curr.get(i.key));
            else c.closed.add(i);
        }
        for (Item i : curr.values())
            if (!prev.containsKey(i.key)) c.newFindings.add(i);
        sortBySeverity(c.closed);
        sortBySeverity(c.stillOpen);
        sortBySeverity(c.newFindings);
        return c;
    }

    private static Map<String, Item> actionable(Entry e) {
        Map<String, Item> map = new LinkedHashMap<>();
        for (Item i : e.items)
            if (i.severity != Finding.Severity.INFO && !map.containsKey(i.key))
                map.put(i.key, i);
        return map;
    }

    private static void sortBySeverity(List<Item> items) {
        items.sort((a, b) -> a.severity.ordinal() - b.severity.ordinal());
    }

    /** Execução mais recente do mesmo tipo+alvo, ou null se for a primeira. */
    public static Entry latestFor(List<Entry> entries, String kind, String target) {
        Entry best = null;
        for (Entry e : entries) {
            if (e.kind.equals(kind) && e.target.equalsIgnoreCase(target)
                    && (best == null || e.timestamp > best.timestamp))
                best = e;
        }
        return best;
    }

    /** Adiciona a entrada e mantém só as {@link #MAX_ENTRIES} mais recentes. */
    public static List<Entry> appendCapped(List<Entry> entries, Entry e) {
        List<Entry> out = new ArrayList<>(entries);
        out.add(e);
        out.sort((a, b) -> Long.compare(b.timestamp, a.timestamp));
        while (out.size() > MAX_ENTRIES) out.remove(out.size() - 1);
        return out;
    }

    // ------------------------------------------------------------ textos
    public static String formatWhen(long timestamp) {
        return new SimpleDateFormat("dd/MM/yyyy HH:mm",
                Locale.forLanguageTag("pt-BR")).format(new Date(timestamp));
    }

    /**
     * Texto da comparação (serve p/ UI e p/ relatório). Se não há execução
     * anterior do mesmo alvo, explica que esta vira a linha de base.
     */
    public static String comparisonText(Comparison c) {
        StringBuilder sb = new StringBuilder();
        sb.append("— Comparação com a execução anterior (antes/depois) —\n");
        if (c == null) {
            sb.append("Primeira execução registrada deste alvo: ela vira a linha "
                    + "de base. Corrija os achados, rode de novo e o app mostra "
                    + "o que fechou e o que continua aberto.\n");
            return sb.toString();
        }
        int delta = c.scoreDelta();
        sb.append("Anterior: ").append(formatWhen(c.previous.timestamp))
                .append(" · score ").append(c.previous.score).append("/100")
                .append(" → agora ").append(c.current.score).append("/100 (")
                .append(delta > 0 ? "+" + delta : String.valueOf(delta)).append(")\n");
        appendItems(sb, "✅ Fechados desde a última execução", c.closed);
        appendItems(sb, "🔴 Continuam abertos", c.stillOpen);
        appendItems(sb, "🆕 Novos nesta execução", c.newFindings);
        if (c.closed.isEmpty() && c.stillOpen.isEmpty() && c.newFindings.isEmpty())
            sb.append("Nenhum achado acionável nas duas execuções. 🎉\n");
        else if (c.stillOpen.isEmpty() && c.newFindings.isEmpty())
            sb.append("Tudo que estava aberto fechou. 🎉 Mantenha o monitoramento.\n");
        return sb.toString();
    }

    private static void appendItems(StringBuilder sb, String label, List<Item> items) {
        if (items.isEmpty()) return;
        sb.append(label).append(" (").append(items.size()).append("):\n");
        for (Item i : items)
            sb.append("   • [").append(severityLabel(i.severity)).append("] ")
                    .append(i.title).append("\n");
    }

    public static String severityLabel(Finding.Severity s) {
        switch (s) {
            case CRITICO: return "CRÍTICO";
            case ALTO:    return "ALTO";
            case MEDIO:   return "MÉDIO";
            case BAIXO:   return "BAIXO";
            default:      return "INFO";
        }
    }

    /**
     * Evolução do score por tipo+alvo (v0.12.0): para cada alvo com 2+
     * execuções, uma linha do tempo em blocos (sparkline ▁▂▃▄▅▆▇█, escala
     * fixa 0–100 p/ não exagerar variação pequena), primeira → última,
     * melhor/pior e achados acionáveis na última. É a leitura rápida de
     * "está melhorando?" p/ quem corrige e retesta — sem gráfico externo,
     * só com o histórico local já guardado.
     */
    public static String trendText(List<Entry> entries) {
        Map<String, List<Entry>> byTarget = new LinkedHashMap<>();
        for (Entry e : entries) {
            String key = e.kind + " · " + e.target;
            byTarget.computeIfAbsent(key, k -> new ArrayList<>()).add(e);
        }
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, List<Entry>> g : byTarget.entrySet()) {
            List<Entry> runs = g.getValue();
            if (runs.size() < 2) continue;
            runs.sort((a, b) -> Long.compare(a.timestamp, b.timestamp));
            Entry first = runs.get(0), last = runs.get(runs.size() - 1);
            int best = Integer.MIN_VALUE, worst = Integer.MAX_VALUE;
            for (Entry e : runs) {
                best = Math.max(best, e.score);
                worst = Math.min(worst, e.score);
            }
            int delta = last.score - first.score;
            if (sb.length() == 0)
                sb.append("📈 Evolução do score por alvo (escala 0–100):\n");
            sb.append("• ").append(g.getKey()).append("\n   ")
                    .append(sparkline(runs)).append("  ")
                    .append(first.score).append(" → ").append(last.score)
                    .append("/100 (").append(delta > 0 ? "+" + delta : String.valueOf(delta))
                    .append(") em ").append(runs.size()).append(" execuções")
                    .append(" · melhor ").append(best).append(" · pior ").append(worst)
                    .append(" · ").append(last.openCount())
                    .append(" achado(s) acionável(is) na última\n");
        }
        return sb.toString();
    }

    /** Sparkline em blocos Unicode, escala fixa 0–100. */
    static String sparkline(List<Entry> runs) {
        String blocks = "▁▂▃▄▅▆▇█";
        StringBuilder sb = new StringBuilder();
        for (Entry e : runs) {
            int clamped = Math.max(0, Math.min(100, e.score));
            sb.append(blocks.charAt(Math.min(7, clamped * 8 / 101)));
        }
        return sb.toString();
    }

    /** Resumo do histórico p/ a aba Relatório (mais recente primeiro). */
    public static String historySummary(List<Entry> entries) {
        if (entries.isEmpty())
            return "Nenhuma execução registrada ainda. Rode uma auditoria e ela "
                    + "fica guardada aqui, só neste aparelho.";
        List<Entry> sorted = new ArrayList<>(entries);
        sorted.sort((a, b) -> Long.compare(b.timestamp, a.timestamp));
        StringBuilder sb = new StringBuilder();
        String trend = trendText(entries);
        if (!trend.isEmpty()) sb.append(trend).append("\n");
        sb.append(sorted.size()).append(" execução(ões) guardada(s) neste aparelho "
                + "(máx. ").append(MAX_ENTRIES).append("):\n");
        for (Entry e : sorted) {
            sb.append("\n• ").append(formatWhen(e.timestamp))
                    .append(" — ").append(e.kind).append(" · ").append(e.target)
                    .append("\n   score ").append(e.score).append("/100 · ")
                    .append(e.openCount()).append(" achado(s) acionável(is)");
        }
        return sb.toString();
    }

    // ------------------------------------------------------- serialização
    // Formato v1, uma entrada por linha, campos em Base64-URL:
    //   kind \t target \t timestamp \t score \t item;item;...
    //   item = severidade \u0001 chave \u0001 título   (tudo em Base64)
    public static String serialize(List<Entry> entries) {
        StringBuilder sb = new StringBuilder();
        for (Entry e : entries) {
            if (sb.length() > 0) sb.append("\n");
            sb.append(enc(e.kind)).append("\t")
                    .append(enc(e.target)).append("\t")
                    .append(e.timestamp).append("\t")
                    .append(e.score).append("\t");
            for (int i = 0; i < e.items.size(); i++) {
                if (i > 0) sb.append(";");
                Item it = e.items.get(i);
                sb.append(enc(it.severity.name() + "\u0001" + it.key + "\u0001" + it.title));
            }
        }
        return sb.toString();
    }

    public static List<Entry> deserialize(String text) {
        List<Entry> out = new ArrayList<>();
        if (text == null || text.trim().isEmpty()) return out;
        for (String line : text.split("\n")) {
            try {
                String[] f = line.split("\t", -1);
                if (f.length < 4) continue;
                Entry e = new Entry(dec(f[0]), dec(f[1]),
                        Long.parseLong(f[2]), Integer.parseInt(f[3]));
                if (f.length >= 5 && !f[4].isEmpty()) {
                    for (String raw : f[4].split(";")) {
                        String[] p = dec(raw).split("\u0001", -1);
                        if (p.length < 3) continue;
                        e.items.add(new Item(p[1], p[2],
                                Finding.Severity.valueOf(p[0])));
                    }
                }
                out.add(e);
            } catch (Exception ignored) {
                // Linha corrompida não derruba o histórico inteiro.
            }
        }
        return out;
    }

    private static String enc(String s) {
        return Base64.getUrlEncoder().withoutPadding()
                .encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static String dec(String s) {
        return new String(Base64.getUrlDecoder().decode(s), StandardCharsets.UTF_8);
    }
}
