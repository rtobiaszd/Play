package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/** Resultado de uma auditoria (DNS ou rede local) já analisado pela IA local. */
public class ScanResult {
    public final String kind;        // "DNS" ou "Rede local"
    public final String target;      // domínio ou sub-rede
    public final List<String> facts = new ArrayList<>();     // dados brutos coletados
    public final List<Finding> findings = new ArrayList<>(); // achados da análise

    public ScanResult(String kind, String target) {
        this.kind = kind;
        this.target = target;
    }

    /** Score 0–100: começa em 100 e desconta os pontos de cada achado. */
    public int score() {
        int s = 100;
        for (Finding f : findings) s -= f.points;
        return Math.max(0, Math.min(100, s));
    }

    public String scoreLabel() {
        int s = score();
        if (s >= 90) return "Excelente";
        if (s >= 75) return "Bom";
        if (s >= 55) return "Atenção";
        if (s >= 35) return "Ruim";
        return "Crítico";
    }

    /** Achados ordenados do mais grave para o menos grave. */
    public List<Finding> sortedFindings() {
        List<Finding> copy = new ArrayList<>(findings);
        Collections.sort(copy, new Comparator<Finding>() {
            @Override public int compare(Finding a, Finding b) {
                return a.severity.ordinal() - b.severity.ordinal();
            }
        });
        return copy;
    }
}
