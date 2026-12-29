package com.rtzd.dnsentinela;

/** Um achado de segurança gerado pela análise local. */
public class Finding {
    public enum Severity { CRITICO, ALTO, MEDIO, BAIXO, INFO }

    public final Severity severity;
    public final String title;
    public final String detail;   // o que foi encontrado (evidência)
    public final String impact;   // por que isso importa
    public final String fix;      // correção recomendada
    public final int points;      // pontos descontados do score (0 = informativo)
    public final String attackPath; // "como entrou": caminho de entrada narrado (pode ser null)
    public final String retest;     // reteste guiado p/ confirmar o fechamento (pode ser null)

    public Finding(Severity severity, String title, String detail,
                   String impact, String fix, int points) {
        this.severity = severity;
        this.title = title;
        this.detail = detail;
        this.impact = impact;
        this.fix = fix;
        this.points = points;
        this.attackPath = null;
        this.retest = null;
    }

    public Finding(Severity severity, String title, String detail,
                   String impact, String fix, int points,
                   String attackPath, String retest) {
        this.severity = severity;
        this.title = title;
        this.detail = detail;
        this.impact = impact;
        this.fix = fix;
        this.points = points;
        this.attackPath = attackPath;
        this.retest = retest;
    }

    public String severityLabel() {
        switch (severity) {
            case CRITICO: return "CRÍTICO";
            case ALTO:    return "ALTO";
            case MEDIO:   return "MÉDIO";
            case BAIXO:   return "BAIXO";
            default:      return "INFO";
        }
    }

    public String emoji() {
        switch (severity) {
            case CRITICO: return "🔴";
            case ALTO:    return "🟠";
            case MEDIO:   return "🟡";
            case BAIXO:   return "🔵";
            default:      return "ℹ️";
        }
    }
}
