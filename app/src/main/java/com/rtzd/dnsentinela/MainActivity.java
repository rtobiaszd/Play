package com.rtzd.dnsentinela;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.util.List;

/**
 * DNSentinela IA — auditoria defensiva de DNS e rede local.
 *
 * Regras de escopo embutidas:
 *  - checkbox de autorização obrigatório antes de qualquer scan;
 *  - testes não destrutivos de configuração/exposição apenas;
 *  - rede local limitada à sub-rede privada do Wi-Fi atual.
 */
public class MainActivity extends Activity {

    private static final int BG = Color.parseColor("#0B1220");
    private static final int CARD = Color.parseColor("#141E33");
    private static final int ACCENT = Color.parseColor("#22C55E");
    private static final int ACCENT2 = Color.parseColor("#38BDF8");
    private static final int TEXT = Color.parseColor("#E5EDF7");
    private static final int MUTED = Color.parseColor("#94A3B8");
    private static final int DANGER = Color.parseColor("#F87171");

    private final AiAnalyzer analyzer = new LocalAiAnalyzer();

    private CheckBox authCheck;
    private CheckBox termCheck;
    private EditText scopeInput;
    private TextView scopeStatus;
    private LinearLayout dnsSection, netSection, attackSection, reportSection;
    private Button tabDns, tabNet, tabAttack, tabReport;
    private EditText domainInput, resolverInput, attackInput;
    private TextView dnsStatus, dnsResult, netStatus, netResult, reportText, scoreView;
    private TextView attackLog, attackResult;
    private TextView connPanel, visibleWifiResult, bleResult;
    private TextView historyView;
    private LinearLayout deviceCards;
    private CheckBox homologCheck;
    private EditText llmUrlInput, llmModelInput, llmKeyInput;
    private TextView llmStatus;
    private ScanResult lastResult;
    private ProgressBar netProgress;
    private Button dnsButton, netButton, attackButton, attackCancelButton;
    private AttackAgent currentAgent;
    private String lastReport = "";
    private boolean busy = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(BG);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16), dp(20), dp(16), dp(28));
        scroll.addView(root);

        TextView title = text("🛡️ DNSentinela IA", 26, TEXT, true);
        root.addView(title);
        root.addView(text("Auditoria de DNS, rede local e simulação de ataque autorizado "
                + "(prova segura, sem dano), com análise de IA no próprio aparelho.", 14, MUTED, false));
        root.addView(text("Motor: " + analyzer.engineName()
                + ". Nada é enviado para servidor nosso; as consultas DNS usam DNS-over-HTTPS público.",
                12, MUTED, false));

        // Autorização obrigatória
        LinearLayout authCard = card();
        authCheck = new CheckBox(this);
        authCheck.setText("Confirmo que tenho autorização para testar este domínio/rede "
                + "(é meu ou tenho permissão do responsável).");
        authCheck.setTextColor(TEXT);
        authCheck.setTextSize(14);
        authCard.addView(authCheck);
        authCard.addView(text("Uso apenas defensivo: testes não destrutivos de configuração "
                + "e exposição. Sem exploração, força bruta ou derrubada de serviço.", 12, MUTED, false));
        authCard.addView(text("📜 Escopo autorizado registrado", 15, TEXT, true));
        authCard.addView(text("Registre os domínios/IPs que são seus (ou com permissão do "
                + "responsável), separados por vírgula. Domínio cobre subdomínios; aceita "
                + "*.dominio, IP e CIDR. DNS e ataque só rodam em alvo dentro do escopo — "
                + "fora da lista, o app recusa antes de qualquer sonda.", 12, MUTED, false));
        scopeInput = input("ex.: meudominio.com.br, homolog.meudominio.com.br",
                InputType.TYPE_TEXT_VARIATION_URI);
        authCard.addView(scopeInput);
        termCheck = new CheckBox(this);
        termCheck.setText("Aceito o termo de responsabilidade: só testo sistemas meus ou "
                + "autorizados, assumo a responsabilidade pelo uso e sei que escopo, aceite "
                + "e execuções ficam registrados neste aparelho (trilha de auditoria).");
        termCheck.setTextColor(TEXT);
        termCheck.setTextSize(14);
        authCard.addView(termCheck);
        scopeStatus = text("", 12, ACCENT2, false);
        authCard.addView(scopeStatus);
        root.addView(authCard);

        // Abas
        LinearLayout tabs = new LinearLayout(this);
        tabs.setOrientation(LinearLayout.HORIZONTAL);
        tabDns = tabButton("🌐 DNS");
        tabNet = tabButton("📡 Rede");
        tabAttack = tabButton("🎯 Ataque");
        tabReport = tabButton("📋 Relatório");
        tabs.addView(tabDns, weight());
        tabs.addView(tabNet, weight());
        tabs.addView(tabAttack, weight());
        tabs.addView(tabReport, weight());
        root.addView(tabs);

        scoreView = text("", 18, ACCENT, true);
        scoreView.setGravity(Gravity.CENTER);
        scoreView.setPadding(0, dp(10), 0, 0);
        root.addView(scoreView);

        dnsSection = buildDnsSection();
        netSection = buildNetSection();
        attackSection = buildAttackSection();
        reportSection = buildReportSection();
        root.addView(dnsSection);
        root.addView(netSection);
        root.addView(attackSection);
        root.addView(reportSection);
        showSection(dnsSection);

        tabDns.setOnClickListener(v -> showSection(dnsSection));
        tabNet.setOnClickListener(v -> { showSection(netSection); refreshConnectivity(); });
        tabAttack.setOnClickListener(v -> showSection(attackSection));
        tabReport.setOnClickListener(v -> showSection(reportSection));

        // Último relatório salvo
        SharedPreferences prefs = getSharedPreferences("dnsentinela", MODE_PRIVATE);
        scopeInput.setText(prefs.getString("scope_v1", ""));
        termCheck.setChecked(prefs.getLong("term_accepted_at", 0) > 0);
        refreshScopeStatus();
        llmUrlInput.setText(prefs.getString("llm_base_url", ""));
        llmModelInput.setText(prefs.getString("llm_model", ""));
        llmKeyInput.setText(prefs.getString("llm_api_key", ""));
        lastReport = prefs.getString("last_report", "");
        if (!lastReport.isEmpty()) reportText.setText(lastReport);
        refreshHistoryView();

        setContentView(scroll);
    }

    // ------------------------------------------------------------ seções
    private LinearLayout buildDnsSection() {
        LinearLayout s = card();
        s.addView(text("Auditoria de DNS do domínio", 18, TEXT, true));
        s.addView(text("Verifica A/AAAA, NS, MX, TXT/SPF, DMARC, CAA, DNSSEC "
                + "e registros expostos. O resultado mostra o resumo dos registros "
                + "levantados e cruza exposição de e-mail (SPF/DMARC) e DNS com os "
                + "achados; fingerprint de servidor/versões com CVEs fica na aba 🎯 Ataque.", 13, MUTED, false));

        domainInput = input("ex.: meudominio.com.br", InputType.TYPE_TEXT_VARIATION_URI);
        s.addView(domainInput);
        resolverInput = input("Opcional: IP do seu servidor DNS p/ testar resolvedor aberto (ex.: 203.0.113.10)",
                InputType.TYPE_CLASS_TEXT);
        s.addView(resolverInput);

        dnsButton = primaryButton("Analisar DNS");
        dnsButton.setOnClickListener(v -> runDnsAudit());
        s.addView(dnsButton);

        dnsStatus = text("", 13, ACCENT2, false);
        s.addView(dnsStatus);
        dnsResult = monoText();
        s.addView(dnsResult);
        return s;
    }

    private LinearLayout buildNetSection() {
        LinearLayout s = card();
        s.addView(text("📶 Conectividade", 18, TEXT, true));
        connPanel = monoText();
        s.addView(connPanel);
        Button connButton = primaryButton("Atualizar painel / permitir acessos");
        connButton.setOnClickListener(v -> {
            requestPermissions(Connectivity.runtimePermissions(), 41);
            refreshConnectivity();
        });
        s.addView(connButton);
        s.addView(text("Modo promíscuo/monitor: o Android comum não expõe captura promíscua "
                + "para apps sem root e hardware/driver compatível — este app não finge captura. "
                + "Usamos o que a plataforma permite: redes Wi-Fi visíveis, dispositivos da rede "
                + "atual e Bluetooth pareado. Nenhum tráfego de terceiros é interceptado.",
                12, MUTED, false));

        s.addView(text("Redes Wi-Fi visíveis (sem estar conectado)", 16, TEXT, true));
        s.addView(text("Scanner sem Wi-Fi: lista as redes ao redor com segurança, canal e sinal, "
                + "mesmo sem conectar em nenhuma. Rede aberta/WEP é marcada como risco. "
                + "Exige permissão de localização (regra do Android).", 13, MUTED, false));
        Button visibleButton = primaryButton("Listar redes Wi-Fi visíveis");
        visibleButton.setOnClickListener(v -> runVisibleWifi());
        s.addView(visibleButton);
        visibleWifiResult = monoText();
        s.addView(visibleWifiResult);

        s.addView(text("Dispositivos Bluetooth/BLE ao redor", 16, TEXT, true));
        s.addView(text("Scan passivo de ~8s: só escuta os anúncios públicos BLE (nome, "
                + "sinal, conectável, serviços anunciados) — nunca conecta nem lê dados. "
                + "Serve p/ reconhecer o que está ao redor e estranhar o desconhecido conectável.",
                13, MUTED, false));
        Button bleButton = primaryButton("Procurar dispositivos BLE");
        bleButton.setOnClickListener(v -> runBleScan());
        s.addView(bleButton);
        bleResult = monoText();
        s.addView(bleResult);

        s.addView(text("Dispositivos na rede local (Wi-Fi)", 18, TEXT, true));
        s.addView(text("Varre apenas a sub-rede privada do Wi-Fi atual (/24) e mostra cada "
                + "dispositivo num cartão: nome, IP, tipo provável, serviços/portas e as brechas "
                + "dele com severidade e correção. Recusa rede pública.", 13, MUTED, false));

        netButton = primaryButton("Escanear rede local");
        netButton.setOnClickListener(v -> runNetworkScan());
        s.addView(netButton);
        deviceCards = new LinearLayout(this);
        deviceCards.setOrientation(LinearLayout.VERTICAL);
        s.addView(deviceCards);

        netProgress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        netProgress.setMax(254);
        netProgress.setVisibility(View.GONE);
        s.addView(netProgress);

        netStatus = text("", 13, ACCENT2, false);
        s.addView(netStatus);
        netResult = monoText();
        s.addView(netResult);
        return s;
    }

    private LinearLayout buildAttackSection() {
        LinearLayout s = card();
        s.addView(text("🎯 Simulação de ataque autorizado", 18, TEXT, true));
        s.addView(text("O agente pensa como atacante no SEU domínio: levanta hipóteses de entrada "
                + "(bypass/exposição de rotas e painéis, HTTP sem criptografia, headers/TLS fracos, "
                + "versão do servidor com CVE conhecido) e valida cada uma com prova segura e mínima, "
                + "parando na porta — sem baixar conteúdo sensível, sem testar senha, sem alterar nada. "
                + "Cada achado mostra como entrou, a correção e o reteste.", 13, MUTED, false));
        attackInput = input("ex.: homolog.meudominio.com.br", InputType.TYPE_TEXT_VARIATION_URI);
        s.addView(attackInput);
        homologCheck = new CheckBox(this);
        homologCheck.setText("🧪 Ambiente de homologação: é meu sistema de testes e quero "
                + "ataque controlado real (sondas executadas de verdade, intensidade controlada) "
                + "para achar a falha antes dos hackers.");
        homologCheck.setTextColor(TEXT);
        homologCheck.setTextSize(14);
        s.addView(homologCheck);
        s.addView(text("Mesmo em homologação: validação para na prova segura da falha — sem "
                + "exploração invasiva, sem extrair dados, sem persistência, sem dano. "
                + "Senha de conta de teste nunca é pedida nem guardada pelo app.", 12, MUTED, false));
        attackButton = primaryButton("Executar ataque controlado autorizado");
        attackButton.setOnClickListener(v -> runAttackSimulation());
        s.addView(attackButton);
        attackCancelButton = primaryButton("Cancelar simulação");
        attackCancelButton.setVisibility(View.GONE);
        attackCancelButton.setOnClickListener(v -> {
            if (currentAgent != null) currentAgent.cancel();
        });
        s.addView(attackCancelButton);
        attackLog = monoText();
        s.addView(attackLog);
        attackResult = monoText();
        s.addView(attackResult);
        return s;
    }

    private LinearLayout buildReportSection() {
        LinearLayout s = card();
        s.addView(text("Relatório da última auditoria", 18, TEXT, true));
        s.addView(text("Gerado em Markdown, pronto para compartilhar com quem cuida "
                + "do domínio/rede.", 13, MUTED, false));

        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        Button share = primaryButton("Compartilhar");
        share.setOnClickListener(v -> shareReport());
        Button copy = primaryButton("Copiar");
        copy.setOnClickListener(v -> copyReport());
        row.addView(share, weight());
        row.addView(copy, weight());
        s.addView(row);
        Button pdf = primaryButton("📄 Exportar PDF");
        pdf.setOnClickListener(v -> exportPdf());
        s.addView(pdf);

        s.addView(text("🕘 Histórico de execuções (antes/depois)", 16, TEXT, true));
        s.addView(text("Cada execução fica guardada só neste aparelho. Ao rodar de novo "
                + "no mesmo alvo, o resultado e o relatório mostram o que fechou, o que "
                + "continua aberto e o que é novo — a prova do reteste após a correção.",
                13, MUTED, false));
        historyView = monoText();
        s.addView(historyView);
        Button clearHistory = primaryButton("Limpar histórico");
        clearHistory.setOnClickListener(v -> {
            getSharedPreferences("dnsentinela", MODE_PRIVATE)
                    .edit().remove("scan_history_v1").apply();
            refreshHistoryView();
            toast("Histórico limpo.");
        });
        s.addView(clearHistory);

        s.addView(text("🤖 IA externa opcional (LLM plugável)", 16, TEXT, true));
        s.addView(text("Desligado por padrão. Se configurar um endpoint compatível com "
                + "a API da OpenAI (servidor local seu, ex.: Ollama/LM Studio na sua rede, "
                + "ou provedor externo com a sua chave), o botão abaixo envia só o resumo "
                + "dos achados do último teste e anexa o parecer ao relatório. A chave fica "
                + "só neste aparelho e nunca entra no relatório.", 13, MUTED, false));
        llmUrlInput = input("URL base, ex.: https://api.openai.com/v1 ou http://192.168.0.10:11434/v1",
                InputType.TYPE_TEXT_VARIATION_URI);
        llmModelInput = input("Modelo, ex.: gpt-4o-mini ou llama3.1",
                InputType.TYPE_CLASS_TEXT);
        llmKeyInput = input("Chave de API (opcional p/ servidor local)",
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        s.addView(llmUrlInput);
        s.addView(llmModelInput);
        s.addView(llmKeyInput);
        Button llmButton = primaryButton("🤖 Pedir parecer da IA externa");
        llmButton.setOnClickListener(v -> requestLlmAdvice());
        s.addView(llmButton);
        llmStatus = text("", 12, MUTED, false);
        s.addView(llmStatus);

        reportText = monoText();
        reportText.setText("Nenhum relatório ainda. Rode uma auditoria de DNS ou de rede local.");
        s.addView(reportText);
        return s;
    }

    // ------------------------------------------------------------ ações
    private boolean authorizedOrWarn() {
        if (!authCheck.isChecked()) {
            toast("Marque a confirmação de autorização antes de escanear.");
            return false;
        }
        if (!termCheck.isChecked()) {
            toast("Aceite o termo de responsabilidade no cartão de escopo antes de escanear.");
            return false;
        }
        return true;
    }

    /**
     * Porta do escopo: DNS/ataque só em alvo registrado. Persiste escopo e
     * aceite do termo (com data) p/ trilha de auditoria no relatório.
     */
    private boolean scopeGate(String target) {
        java.util.List<String> entries = ScopeRegistry.parse(scopeInput.getText().toString());
        if (entries.isEmpty()) {
            toast("Registre seu escopo autorizado (domínios/IPs) no cartão do topo antes de testar.");
            scopeStatus.setText("⚠️ Escopo vazio: registre seus domínios/IPs para liberar o teste.");
            return false;
        }
        if (!ScopeRegistry.isInScope(entries, target)) {
            toast("Alvo fora do escopo registrado — teste recusado. Se é seu, adicione ao escopo.");
            scopeStatus.setText("⛔ " + target + " fora do escopo registrado: "
                    + ScopeRegistry.serialize(entries));
            return false;
        }
        SharedPreferences prefs = getSharedPreferences("dnsentinela", MODE_PRIVATE);
        long termAt = prefs.getLong("term_accepted_at", 0);
        if (termAt == 0) termAt = System.currentTimeMillis();
        prefs.edit()
                .putString("scope_v1", ScopeRegistry.serialize(entries))
                .putLong("term_accepted_at", termAt)
                .apply();
        scopeInput.setText(ScopeRegistry.serialize(entries));
        refreshScopeStatus();
        return true;
    }

    private void refreshScopeStatus() {
        if (scopeStatus == null) return;
        java.util.List<String> entries = ScopeRegistry.parse(scopeInput.getText().toString());
        scopeStatus.setText(entries.isEmpty()
                ? "Nenhum escopo registrado ainda."
                : "✅ Escopo registrado: " + ScopeRegistry.serialize(entries));
    }

    private void runDnsAudit() {
        if (busy || !authorizedOrWarn()) return;
        final String domain = DnsAuditor.sanitizeDomain(domainInput.getText().toString());
        if (domain == null) {
            toast("Domínio inválido. Ex.: meudominio.com.br");
            return;
        }
        if (!scopeGate(domain)) return;
        final String resolver = resolverInput.getText().toString().trim();
        setBusy(true);
        dnsStatus.setText("Consultando DNS de " + domain + "…");
        dnsResult.setText("");

        new Thread(() -> {
            try {
                DnsAuditor.DnsData data = new DnsAuditor()
                        .collect(domain, resolver.isEmpty() ? null : resolver);
                ScanResult result = new ScanResult("Auditoria de DNS", domain);
                analyzer.analyzeDns(data, result);
                runOnUiThread(() -> {
                    setBusy(false);
                    dnsStatus.setText("Concluído.");
                    String comparison = finishRun(result, analyzer.engineName());
                    dnsResult.setText(dnsSummary(data) + renderResult(result)
                            + "\n\n" + comparison);
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    setBusy(false);
                    dnsStatus.setText("Erro: " + e.getMessage()
                            + " — confira sua conexão e tente de novo.");
                });
            }
        }).start();
    }

    private void runNetworkScan() {
        if (busy || !authorizedOrWarn()) return;
        final NetworkScanner scanner = new NetworkScanner();
        final NetworkScanner.LocalNet net = scanner.detectLocalNet(this);
        if (net == null) {
            toast("Não detectei Wi-Fi em rede privada. Conecte no Wi-Fi da rede que você quer auditar.");
            netStatus.setText("Sem Wi-Fi privado detectado — scan recusado por segurança.");
            return;
        }
        setBusy(true);
        netProgress.setVisibility(View.VISIBLE);
        netProgress.setProgress(0);
        netStatus.setText("Varrendo " + net.subnetBase + "0/24 "
                + "(você: " + net.selfIp + ", gateway: "
                + (net.gatewayIp == null ? "?" : net.gatewayIp) + ")…");
        netResult.setText("");

        new Thread(() -> {
            List<NetworkScanner.HostInfo> hosts = scanner.scan(net, (done, total, ip) ->
                    runOnUiThread(() -> {
                        netProgress.setProgress(done);
                        netStatus.setText("Varrendo " + net.subnetBase + "0/24 — "
                                + done + "/" + total);
                    }));
            ScanResult result = new ScanResult("Rede local (Wi-Fi)", net.subnetBase + "0/24");
            analyzer.analyzeNetwork(hosts, result);
            runOnUiThread(() -> {
                setBusy(false);
                netProgress.setVisibility(View.GONE);
                netStatus.setText("Concluído: " + hosts.size() + " dispositivo(s) respondendo.");
                renderDeviceCards(hosts);
                String comparison = finishRun(result, analyzer.engineName());
                netResult.setText(renderResult(result) + "\n\n" + comparison);
            });
        }).start();
    }

    private void runAttackSimulation() {
        if (busy || !authorizedOrWarn()) return;
        final String domain = DnsAuditor.sanitizeDomain(attackInput.getText().toString());
        if (domain == null) {
            toast("Domínio inválido. Ex.: meudominio.com.br");
            return;
        }
        if (!scopeGate(domain)) return;
        setBusy(true);
        attackCancelButton.setVisibility(View.VISIBLE);
        attackLog.setText("");
        attackResult.setText("");
        final AttackAgent agent = new AttackAgent();
        currentAgent = agent;
        final boolean homolog = homologCheck.isChecked();
        new Thread(() -> {
            ScanResult result = agent.run(domain, line ->
                    runOnUiThread(() -> attackLog.append(line + "\n")), homolog);
            runOnUiThread(() -> {
                setBusy(false);
                attackCancelButton.setVisibility(View.GONE);
                currentAgent = null;
                String comparison = finishRun(result, agent.engineName());
                attackResult.setText(renderResult(result) + "\n\n" + comparison);
            });
        }).start();
    }


    private void refreshConnectivity() {
        if (connPanel == null) return;
        Connectivity.Snapshot c = Connectivity.snapshot(this);
        StringBuilder sb = new StringBuilder();
        sb.append("Wi-Fi: ").append(c.wifiOn ? "ligado" : "DESLIGADO");
        if (c.wifiConnected) {
            sb.append(" — conectado");
            if (c.ssid != null) sb.append(" em \"").append(c.ssid).append("\"");
            else if (!c.locationGranted) sb.append(" (nome da rede exige permissão de localização)");
            sb.append("\n  IP ").append(c.selfIp)
              .append(" · gateway ").append(c.gatewayIp == null ? "?" : c.gatewayIp);
            if (c.frequencyMhz > 0)
                sb.append(" · ").append(Connectivity.bandLabel(c.frequencyMhz))
                  .append(" canal ").append(Connectivity.channelFromFrequency(c.frequencyMhz));
            if (c.linkSpeedMbps > 0) sb.append(" · ").append(c.linkSpeedMbps).append(" Mbps");
            if (c.rssiDbm != Integer.MIN_VALUE) sb.append(" · sinal ").append(c.rssiDbm).append(" dBm");
        } else if (c.wifiOn) {
            sb.append(" — não conectado (o scanner de redes visíveis funciona assim mesmo)");
        }
        sb.append("\nRede móvel: ");
        if (c.mobileGeneration != null) sb.append(c.mobileGeneration);
        else if (c.mobileActive) sb.append("ativa (geração exige permissão de telefone)");
        else sb.append("não é a conexão ativa");
        if (c.mobileOperator != null) sb.append(" · ").append(c.mobileOperator);
        sb.append("\nBluetooth: ");
        if (!c.bluetoothAvailable) sb.append("indisponível neste aparelho");
        else if (!c.bluetoothOn) sb.append("DESLIGADO");
        else if (c.bondedNeedsPermission) sb.append("ligado (pareados exigem permissão Bluetooth)");
        else {
            sb.append("ligado · ").append(c.bondedDevices.size()).append(" pareado(s)");
            for (String d : c.bondedDevices) sb.append("\n  • ").append(d);
        }
        connPanel.setText(sb.toString());
    }

    private void runVisibleWifi() {
        refreshConnectivity();
        Connectivity.Snapshot c = Connectivity.snapshot(this);
        if (!c.wifiOn) {
            visibleWifiResult.setText("Wi-Fi desligado: ligue o Wi-Fi para listar as redes ao redor "
                    + "(não precisa conectar em nenhuma).");
            return;
        }
        if (!c.locationGranted) {
            requestPermissions(Connectivity.runtimePermissions(), 41);
            visibleWifiResult.setText("O Android exige permissão de localização para listar redes "
                    + "Wi-Fi visíveis. Permita e toque de novo — a localização não é enviada a ninguém.");
            return;
        }
        visibleWifiResult.setText("Procurando redes visíveis…");
        new Thread(() -> {
            java.util.List<Connectivity.VisibleNetwork> nets =
                    Connectivity.visibleWifiNetworks(this);
            runOnUiThread(() -> {
                if (nets.isEmpty()) {
                    visibleWifiResult.setText("Nenhuma rede retornada agora (o Android limita a "
                            + "frequência do scan). Aguarde alguns segundos e tente de novo.");
                    return;
                }
                StringBuilder sb = new StringBuilder();
                sb.append(nets.size()).append(" rede(s) visível(is), da mais forte p/ mais fraca:\n");
                for (Connectivity.VisibleNetwork n : nets) {
                    sb.append(n.risky ? "\n⚠️ " : "\n• ").append(n.ssid)
                      .append(" — ").append(n.security)
                      .append(" · ").append(Connectivity.bandLabel(n.frequencyMhz))
                      .append(" canal ").append(Connectivity.channelFromFrequency(n.frequencyMhz))
                      .append(" · ").append(n.levelDbm).append(" dBm")
                      .append("\n   AP ").append(n.bssid == null ? "" : n.bssid)
                      .append(" · ").append(MacVendor.label(n.bssid));
                    if (n.security.equals("Aberta"))
                        sb.append("\n   RISCO: rede aberta, tráfego sem criptografia do Wi-Fi.");
                    else if (n.security.equals("WEP"))
                        sb.append("\n   RISCO: WEP é quebrado em minutos; migre p/ WPA2/WPA3.");
                }
                visibleWifiResult.setText(sb.toString());
            });
        }).start();
    }

    private void runBleScan() {
        refreshConnectivity();
        bleResult.setText("Procurando dispositivos BLE por ~8 segundos (só anúncios, sem conectar)…");
        Connectivity.scanBle(this, 8000, (devices, error) -> runOnUiThread(() -> {
            if (error != null) {
                bleResult.setText(error);
                requestPermissions(Connectivity.runtimePermissions(), 41);
                return;
            }
            if (devices.isEmpty()) {
                bleResult.setText("Nenhum anúncio BLE ouvido agora. Confira se o Bluetooth "
                        + "está ligado e tente de novo perto dos seus aparelhos.");
                return;
            }
            StringBuilder sb = new StringBuilder();
            sb.append(devices.size()).append(" dispositivo(s) BLE, do sinal mais forte p/ mais fraco:");
            for (Connectivity.BleDevice b : devices) {
                sb.append("\n• ")
                  .append(b.name == null || b.name.isEmpty() ? "(sem nome)" : b.name)
                  .append(" · ").append(b.rssiDbm).append(" dBm (")
                  .append(Connectivity.bleSignalLabel(b.rssiDbm)).append(")")
                  .append(b.connectable ? " · conectável" : " · não conectável")
                  .append(" · ").append(b.serviceCount).append(" serviço(s) anunciado(s)")
                  .append("\n   ").append(MacVendor.label(b.address))
                  .append("\n   ").append(Connectivity.bleRiskLabel(b));
            }
            sb.append("\nEndereços BLE podem ser aleatórios/rotativos; nenhum dispositivo foi acessado.");
            bleResult.setText(sb.toString());
        }));
    }

    private void renderDeviceCards(java.util.List<NetworkScanner.HostInfo> hosts) {
        deviceCards.removeAllViews();
        for (NetworkScanner.HostInfo h : hosts) {
            LinearLayout card = new LinearLayout(this);
            card.setOrientation(LinearLayout.VERTICAL);
            card.setPadding(dp(12), dp(10), dp(12), dp(10));
            GradientDrawable bg = new GradientDrawable();
            bg.setColor(Color.parseColor("#0F1930"));
            bg.setCornerRadius(dp(10));
            bg.setStroke(dp(1), Color.parseColor("#26365C"));
            card.setBackground(bg);
            LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            p.setMargins(0, dp(8), 0, 0);
            card.setLayoutParams(p);
            String title = (h.hostname != null ? h.hostname : h.ip)
                    + (h.isGateway ? "  [roteador/gateway]" : h.isSelf ? "  [este aparelho]" : "");
            card.addView(text("📟 " + title, 15, TEXT, true));
            card.addView(text("IP " + h.ip + " · " + NetworkScanner.probableType(h)
                    + " · MAC/fabricante: não exposto pelo Android sem root nesta rede",
                    12, MUTED, false));
            if (h.openPorts.isEmpty()) {
                card.addView(text("Serviços: nenhuma porta comum aberta.", 13, TEXT, false));
            } else {
                StringBuilder ports = new StringBuilder("Serviços/portas: ");
                for (int i = 0; i < h.openPorts.size(); i++) {
                    if (i > 0) ports.append(", ");
                    int port = h.openPorts.get(i);
                    ports.append(port).append("/").append(NetworkScanner.portName(port));
                }
                card.addView(text(ports.toString(), 13, TEXT, false));
            }
            for (String breach : NetworkScanner.deviceBreaches(h))
                card.addView(text(breach, 13, TEXT, false));
            deviceCards.addView(card);
        }
    }

    private String dnsSummary(DnsAuditor.DnsData data) {
        StringBuilder sb = new StringBuilder("— Registros levantados —\n");
        String[] types = {"A", "AAAA", "NS", "MX", "TXT", "SOA", "CAA"};
        for (String t : types) {
            java.util.List<String> vals = data.get(t);
            sb.append(t).append(": ");
            if (vals.isEmpty()) sb.append("(nenhum)\n");
            else {
                sb.append(vals.size()).append(" registro(s)\n");
                for (String v : vals) sb.append("   ").append(v).append("\n");
            }
        }
        sb.append("DMARC: ").append(data.dmarc == null ? "(ausente)" : data.dmarc).append("\n");
        sb.append("DNSSEC validado (flag AD): ").append(data.dnssecValidated ? "sim" : "não")
          .append("\n\n");
        return sb.toString();
    }

    private String renderResult(ScanResult r) {
        StringBuilder sb = new StringBuilder();
        sb.append("Score: ").append(r.score()).append("/100 (")
                .append(r.scoreLabel()).append(")\n\n");
        for (String f : r.facts) sb.append("• ").append(f).append("\n");
        java.util.List<AttackChain> chains = AttackChain.analyze(r.findings);
        if (!chains.isEmpty()) {
            sb.append("\n— Cadeia de ataque plausível (IA) —\n");
            for (AttackChain c : chains) {
                sb.append("\n[").append(c.severityLabel()).append("] ")
                        .append(c.title).append("\n");
                for (int i = 0; i < c.steps.size(); i++)
                    sb.append("   ").append(i + 1).append(". ")
                            .append(c.steps.get(i)).append("\n");
                sb.append("   Quebre primeiro aqui: ").append(c.breakFirst).append("\n");
            }
        }
        sb.append("\n— Achados —\n");
        for (Finding f : r.sortedFindings()) {
            sb.append("\n").append(f.emoji()).append(" [").append(f.severityLabel())
                    .append("] ").append(f.title).append("\n")
                    .append("   ").append(f.detail).append("\n");
            if (f.attackPath != null)
                sb.append("   Como entrou: ").append(f.attackPath).append("\n");
            sb.append("   Correção: ").append(f.fix).append("\n");
            if (f.retest != null)
                sb.append("   Reteste: ").append(f.retest).append("\n");
        }
        sb.append("\nRelatório completo na aba 📋 Relatório.");
        return sb.toString();
    }

    /**
     * Fecha uma execução: compara com a anterior do mesmo alvo (antes/depois),
     * guarda no histórico local, monta e salva o relatório. Devolve o texto
     * da comparação p/ mostrar junto do resultado.
     */
    private String finishRun(ScanResult result, String engineName) {
        lastResult = result;
        SharedPreferences prefs = getSharedPreferences("dnsentinela", MODE_PRIVATE);
        java.util.List<ScanHistory.Entry> entries =
                ScanHistory.deserialize(prefs.getString("scan_history_v1", ""));
        ScanHistory.Entry current =
                ScanHistory.fromResult(result, System.currentTimeMillis());
        ScanHistory.Entry previous =
                ScanHistory.latestFor(entries, result.kind, result.target);
        String comparison = ScanHistory.comparisonText(previous == null
                ? null : ScanHistory.compare(previous, current));
        entries = ScanHistory.appendCapped(entries, current);
        String report = ReportBuilder.build(result, engineName, comparison)
                + ScopeRegistry.auditSection(
                        ScopeRegistry.parse(prefs.getString("scope_v1", "")),
                        prefs.getLong("term_accepted_at", 0), result.target);
        lastReport = report;
        reportText.setText(report);
        scoreView.setText("Score " + result.score() + "/100 — " + result.scoreLabel()
                + "  (" + result.target + ")");
        scoreView.setTextColor(result.score() >= 75 ? ACCENT
                : result.score() >= 55 ? Color.parseColor("#FACC15") : DANGER);
        prefs.edit()
                .putString("last_report", report)
                .putString("scan_history_v1", ScanHistory.serialize(entries))
                .apply();
        refreshHistoryView();
        return comparison;
    }

    /** Parecer opcional do LLM configurado pelo usuário; anexa ao relatório. */
    private void requestLlmAdvice() {
        if (lastResult == null) {
            toast("Rode uma auditoria nesta sessão antes de pedir o parecer.");
            return;
        }
        String baseUrl = llmUrlInput.getText().toString();
        String model = llmModelInput.getText().toString();
        String apiKey = llmKeyInput.getText().toString();
        if (!LlmAdvisor.isConfigured(baseUrl, model)) {
            toast("Configure a URL base e o modelo do LLM.");
            return;
        }
        getSharedPreferences("dnsentinela", MODE_PRIVATE).edit()
                .putString("llm_base_url", baseUrl.trim())
                .putString("llm_model", model.trim())
                .putString("llm_api_key", apiKey.trim())
                .apply();
        llmStatus.setText("Pedindo parecer ao LLM (" + model.trim() + ")…");
        ScanResult snapshot = lastResult;
        new Thread(() -> {
            try {
                String advice = LlmAdvisor.advise(baseUrl, model, apiKey, snapshot);
                runOnUiThread(() -> {
                    lastReport = lastReport + LlmAdvisor.reportSection(model, advice);
                    reportText.setText(lastReport);
                    getSharedPreferences("dnsentinela", MODE_PRIVATE).edit()
                            .putString("last_report", lastReport).apply();
                    llmStatus.setText("Parecer anexado ao fim do relatório. "
                            + "Confira antes de agir.");
                });
            } catch (Exception e) {
                String msg = e.getMessage() == null ? e.toString() : e.getMessage();
                runOnUiThread(() -> llmStatus.setText(
                        "Não deu para falar com o LLM: " + msg
                        + " O relatório local segue válido sem o parecer."));
            }
        }).start();
    }

    private void refreshHistoryView() {
        if (historyView == null) return;
        java.util.List<ScanHistory.Entry> entries = ScanHistory.deserialize(
                getSharedPreferences("dnsentinela", MODE_PRIVATE)
                        .getString("scan_history_v1", ""));
        historyView.setText(ScanHistory.historySummary(entries));
    }

    private void shareReport() {
        if (lastReport.isEmpty()) { toast("Nenhum relatório ainda."); return; }
        Intent send = new Intent(Intent.ACTION_SEND);
        send.setType("text/plain");
        send.putExtra(Intent.EXTRA_SUBJECT, "DNSentinela IA — Relatório de auditoria");
        send.putExtra(Intent.EXTRA_TEXT, lastReport);
        startActivity(Intent.createChooser(send, "Compartilhar relatório"));
    }

    private static final int REQ_CREATE_PDF = 4101;

    private void exportPdf() {
        if (lastReport.isEmpty()) { toast("Nenhum relatório ainda."); return; }
        Intent create = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        create.addCategory(Intent.CATEGORY_OPENABLE);
        create.setType("application/pdf");
        String stamp = new java.text.SimpleDateFormat("yyyyMMdd-HHmm",
                java.util.Locale.ROOT).format(new java.util.Date());
        create.putExtra(Intent.EXTRA_TITLE, "dnsentinela-relatorio-" + stamp + ".pdf");
        startActivityForResult(create, REQ_CREATE_PDF);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != REQ_CREATE_PDF || resultCode != RESULT_OK
                || data == null || data.getData() == null) return;
        new Thread(() -> {
            String msg;
            try (java.io.OutputStream out =
                         getContentResolver().openOutputStream(data.getData())) {
                if (out == null) throw new java.io.IOException("sem destino");
                PdfExporter.writePdf(lastReport, out);
                msg = "PDF exportado.";
            } catch (Exception e) {
                msg = "Falha ao exportar PDF: " + e.getMessage();
            }
            String m = msg;
            runOnUiThread(() -> toast(m));
        }).start();
    }

    private void copyReport() {
        if (lastReport.isEmpty()) { toast("Nenhum relatório ainda."); return; }
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        cm.setPrimaryClip(ClipData.newPlainText("relatorio-dnsentinela", lastReport));
        toast("Relatório copiado.");
    }

    // ------------------------------------------------------------ UI util
    private void showSection(LinearLayout section) {
        dnsSection.setVisibility(section == dnsSection ? View.VISIBLE : View.GONE);
        netSection.setVisibility(section == netSection ? View.VISIBLE : View.GONE);
        attackSection.setVisibility(section == attackSection ? View.VISIBLE : View.GONE);
        reportSection.setVisibility(section == reportSection ? View.VISIBLE : View.GONE);
        styleTab(tabDns, section == dnsSection);
        styleTab(tabNet, section == netSection);
        styleTab(tabAttack, section == attackSection);
        styleTab(tabReport, section == reportSection);
    }

    private void setBusy(boolean b) {
        busy = b;
        dnsButton.setEnabled(!b);
        netButton.setEnabled(!b);
        attackButton.setEnabled(!b);
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density);
    }

    private LinearLayout.LayoutParams weight() {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        p.setMargins(dp(3), dp(3), dp(3), dp(3));
        return p;
    }

    private LinearLayout card() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setPadding(dp(14), dp(14), dp(14), dp(14));
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(CARD);
        bg.setCornerRadius(dp(14));
        l.setBackground(bg);
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        p.setMargins(0, dp(10), 0, 0);
        l.setLayoutParams(p);
        return l;
    }

    private TextView text(String s, int size, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(size);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setPadding(0, dp(3), 0, dp(3));
        return t;
    }

    private TextView monoText() {
        TextView t = text("", 13, TEXT, false);
        t.setTypeface(Typeface.MONOSPACE);
        t.setTextIsSelectable(true);
        return t;
    }

    private EditText input(String hint, int type) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setHintTextColor(MUTED);
        e.setTextColor(TEXT);
        e.setInputType(type);
        e.setSingleLine(true);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor("#0F1930"));
        bg.setCornerRadius(dp(10));
        bg.setStroke(dp(1), Color.parseColor("#26365C"));
        e.setBackground(bg);
        e.setPadding(dp(12), dp(12), dp(12), dp(12));
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        p.setMargins(0, dp(8), 0, 0);
        e.setLayoutParams(p);
        return e;
    }

    private Button primaryButton(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextColor(Color.parseColor("#06281A"));
        b.setTypeface(Typeface.DEFAULT_BOLD);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(ACCENT);
        bg.setCornerRadius(dp(10));
        b.setBackground(bg);
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        p.setMargins(0, dp(10), 0, dp(4));
        b.setLayoutParams(p);
        return b;
    }

    private Button tabButton(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextSize(13);
        return b;
    }

    private void styleTab(Button b, boolean active) {
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(active ? ACCENT2 : CARD);
        bg.setCornerRadius(dp(10));
        b.setBackground(bg);
        b.setTextColor(active ? Color.parseColor("#04263B") : TEXT);
        b.setTypeface(active ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT);
    }

    private void toast(String msg) {
        Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
    }
}
