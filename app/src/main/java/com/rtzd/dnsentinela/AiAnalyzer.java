package com.rtzd.dnsentinela;

import java.util.List;

/**
 * Motor de análise de segurança do DNSentinela.
 *
 * No MVP, a implementação é {@link LocalAiAnalyzer}: heurísticas offline,
 * rodando 100% no aparelho, sem enviar nada para fora.
 *
 * A interface existe para plugar depois, sem mexer no resto do app:
 *  - um modelo de linguagem local (ex.: Gemma via MediaPipe LLM Inference), ou
 *  - uma API externa de IA usando a chave do próprio usuário.
 */
public interface AiAnalyzer {
    /** Nome amigável do motor, exibido na UI e no relatório. */
    String engineName();

    /** Analisa os dados coletados de um domínio e preenche os achados. */
    void analyzeDns(DnsAuditor.DnsData data, ScanResult result);

    /** Analisa os dispositivos encontrados na rede local. */
    void analyzeNetwork(List<NetworkScanner.HostInfo> hosts, ScanResult result);
}
