package com.rtzd.dnsentinela;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/** Monta o relatório em Markdown (compartilhável/copiável). */
public class ReportBuilder {

    public static String build(ScanResult r, String engineName) {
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

        sb.append("## Plano de ação priorizado\n\n");
        int n = 1;
        for (Finding f : sorted) {
            if (f.severity == Finding.Severity.INFO) continue;
            sb.append(n++).append(". **").append(f.title).append("** — ")
                    .append(f.fix).append("\n");
        }
        if (n == 1) sb.append("Nada urgente: mantenha monitoramento e boas práticas.\n");

        sb.append("\n---\nGerado pelo DNSentinela IA (MVP). Análise heurística local offline; "
                + "não substitui auditoria profissional nem teste de intrusão autorizado.\n");
        return sb.toString();
    }
}
