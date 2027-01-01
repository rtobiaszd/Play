package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Resumo executivo do agente (lógica pura, testável): traduz os achados
 * em veredito curto p/ dono/empresa — quantas portas abertas por
 * severidade, as 3 prioridades por explorabilidade e o próximo passo
 * concreto (corrigir + retestar). Só lê evidência já coletada com prova
 * segura; nenhum passo novo é executado contra o alvo.
 */
public class ExecutiveSummary {

    /** Achados acionáveis (tudo menos INFO), mais explorável primeiro. */
    public static List<Finding> actionableByExploitability(List<Finding> findings) {
        List<Finding> out = new ArrayList<>();
        if (findings != null) for (Finding f : findings)
            if (f != null && f.severity != Finding.Severity.INFO) out.add(f);
        Collections.sort(out, (a, b) -> {
            int d = AttackChain.exploitability(b) - AttackChain.exploitability(a);
            return d != 0 ? d : a.severity.ordinal() - b.severity.ordinal();
        });
        return out;
    }

    public static int count(List<Finding> findings, Finding.Severity sev) {
        int n = 0;
        if (findings != null) for (Finding f : findings)
            if (f != null && f.severity == sev) n++;
        return n;
    }

    /** Veredito em uma frase, proporcional à pior severidade presente. */
    public static String verdict(List<Finding> findings) {
        if (count(findings, Finding.Severity.CRITICO) > 0)
            return "🔴 Porta de entrada provável aberta: há achado crítico validado com prova segura — feche hoje, antes de qualquer outra melhoria.";
        if (count(findings, Finding.Severity.ALTO) > 0)
            return "🟠 Risco alto: há caminho plausível de entrada; corrija os itens altos nesta semana e reteste.";
        if (count(findings, Finding.Severity.MEDIO) > 0)
            return "🟡 Risco moderado: nenhuma porta escancarada, mas há fraquezas que um atacante combinaria — planeje a correção.";
        if (count(findings, Finding.Severity.BAIXO) > 0)
            return "🔵 Risco baixo: só ajustes finos de endurecimento; mantenha monitoramento e reteste periódico.";
        return "✅ Nenhuma brecha acionável nesta execução (só fatos informativos). Mantenha o monitoramento: superfície muda a cada deploy.";
    }

    /** Seção Markdown pronta p/ o topo do relatório. */
    public static String markdown(ScanResult r) {
        List<Finding> top = actionableByExploitability(r.findings);
        StringBuilder sb = new StringBuilder();
        sb.append("## Resumo executivo (agente)\n\n");
        sb.append(verdict(r.findings)).append("\n\n");
        sb.append("- **Portas por severidade:** ")
                .append(count(r.findings, Finding.Severity.CRITICO)).append(" crítica(s), ")
                .append(count(r.findings, Finding.Severity.ALTO)).append(" alta(s), ")
                .append(count(r.findings, Finding.Severity.MEDIO)).append(" média(s), ")
                .append(count(r.findings, Finding.Severity.BAIXO)).append(" baixa(s), ")
                .append(count(r.findings, Finding.Severity.INFO)).append(" fato(s) informativo(s)\n");
        if (!top.isEmpty()) {
            sb.append("- **Feche primeiro (por explorabilidade):**\n");
            for (int i = 0; i < Math.min(3, top.size()); i++) {
                Finding f = top.get(i);
                sb.append("  ").append(i + 1).append(". **").append(f.title)
                        .append("** (").append(f.severityLabel())
                        .append(", explorabilidade ").append(AttackChain.exploitability(f))
                        .append("/100) — ").append(f.fix).append("\n");
            }
            sb.append("- **Próximo passo:** corrija o item 1, rode a mesma simulação de novo "
                    + "e só considere fechado quando ele sumir da comparação antes/depois. "
                    + "Detalhes, cadeia de ataque e plano completo abaixo.\n");
        } else {
            sb.append("- **Próximo passo:** agende novo teste após o próximo deploy/mudança "
                    + "de DNS e guarde este relatório como linha de base.\n");
        }
        sb.append("\n");
        return sb.toString();
    }
}
