package com.rtzd.dnsentinela;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/** Monta o relatório em Markdown (compartilhável/copiável). */
public class ReportBuilder {

    public static String build(ScanResult r, String engineName) {
        return build(r, engineName, null);
    }

    /** comparisonText: comparação antes/depois (ScanHistory) ou null. */
    public static String build(ScanResult r, String engineName, String comparisonText) {
        StringBuilder sb = new StringBuilder();
        String when = new SimpleDateFormat("dd/MM/yyyy HH:mm", Locale.forLanguageTag("pt-BR"))
                .format(new Date());
        sb.append("# DNSentinela IA — Relatório de auditoria\n\n");
        sb.append("- **Data:** ").append(when).append("\n");
        sb.append("- **Tipo:** ").append(r.kind).append("\n");
        sb.append("- **Alvo:** ").append(r.target).append("\n");
        sb.append("- **Score de segurança:** ").append(r.score()).append("/100 (")
                .append(r.scoreLabel()).append(")\n");
        sb.append("- **Motor de análise:** ").append(engineName).append("\n");
        sb.append("- **Escopo:** teste autorizado e sem dano, em alvo que o usuário declarou ser dele ou ter autorização para testar. Prova mínima: nenhuma exploração, nenhum dado acessado/alterado.\n\n");

        sb.append(ExecutiveSummary.markdown(r));

        sb.append("## Dados coletados\n\n");
        for (String f : r.facts) sb.append("- ").append(f).append("\n");

        sb.append("\n## Achados (do mais grave ao menos grave)\n\n");
        List<Finding> sorted = r.sortedFindings();
        if (sorted.isEmpty()) sb.append("Nenhum achado.\n");
        for (Finding f : sorted) {
            sb.append("### ").append(f.emoji()).append(" [").append(f.severityLabel())
                    .append("] ").append(f.title).append("\n\n");
            sb.append("- **Evidência:** ").append(f.detail).append("\n");
            sb.append("- **Impacto:** ").append(f.impact).append("\n");
            if (f.attackPath != null)
                sb.append("- **Como entrou (caminho de ataque):** ").append(f.attackPath).append("\n");
            sb.append("- **Correção recomendada:** ").append(f.fix).append("\n");
            if (f.retest != null)
                sb.append("- **Reteste para confirmar o fechamento:** ").append(f.retest).append("\n");
            sb.append("\n");
        }

        // Correlação: como os achados se combinam num caminho de ataque.
        List<AttackChain> chains = AttackChain.analyze(r.findings);
        if (!chains.isEmpty()) {
            sb.append("## Cadeia de ataque plausível (correlação da IA)\n\n");
            sb.append("Como um atacante combinaria os achados acima — caminho descrito, "
                    + "nenhum passo executado além da prova segura já relatada.\n\n");
            for (AttackChain c : chains) {
                sb.append("### [").append(c.severityLabel()).append("] ")
                        .append(c.title).append("\n\n");
                for (int i = 0; i < c.steps.size(); i++)
                    sb.append(i + 1).append(". ").append(c.steps.get(i)).append("\n");
                sb.append("- **Quebre a cadeia primeiro aqui:** ").append(c.breakFirst).append("\n");
                sb.append("- **Confiança da correlação:** ").append(c.confidence).append("\n\n");
            }
        }

        sb.append("## Plano de blindagem priorizado (feche nesta ordem)\n\n");
        sb.append("Ordenado por explorabilidade prática: o item 1 é a porta mais "
                + "provável de entrada. Corrija um bloco, rode a simulação de novo "
                + "(reteste antes/depois) e só considere fechado quando o achado "
                + "sumir da nova execução — guarde os dois relatórios como prova.\n\n");
        List<Finding> byExploitability = new java.util.ArrayList<>(sorted);
        java.util.Collections.sort(byExploitability, (a, b) -> {
            int d = AttackChain.exploitability(b) - AttackChain.exploitability(a);
            return d != 0 ? d : a.severity.ordinal() - b.severity.ordinal();
        });
        int n = 1;
        for (Finding f : byExploitability) {
            if (f.severity == Finding.Severity.INFO) continue;
            sb.append(n++).append(". **").append(f.title).append("** (explorabilidade ")
                    .append(AttackChain.exploitability(f)).append("/100) — ")
                    .append(f.fix).append("\n");
            if (f.retest != null)
                sb.append("   - Reteste: ").append(f.retest).append("\n");
        }
        if (n == 1) sb.append("Nada urgente: mantenha monitoramento e boas práticas.\n");

        if (comparisonText != null && !comparisonText.isEmpty()) {
            sb.append("\n## Comparação antes/depois (histórico local)\n\n");
            sb.append(comparisonText);
            if (!comparisonText.endsWith("\n")) sb.append("\n");
        }

        sb.append("\n---\nGerado pelo DNSentinela IA (MVP). Análise heurística local offline; "
                + "não substitui auditoria profissional nem teste de intrusão autorizado.\n");
        return sb.toString();
    }
}
