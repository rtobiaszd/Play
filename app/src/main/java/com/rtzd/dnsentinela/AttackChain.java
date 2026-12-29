package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Correlação de achados em cadeia de ataque plausível (IA local).
 *
 * Achados isolados subestimam o risco: um atacante de verdade combina
 * portas — lê a versão anunciada, escolhe o exploit do CVE, entra pelo
 * painel exposto; ou baixa o .env aberto e usa a senha do banco. Esta
 * classe liga os achados de uma execução nesses caminhos, na ordem em
 * que um atacante os usaria, e aponta a correção que quebra a cadeia
 * primeiro (o elo mais barato de fechar).
 *
 * É só descrição de caminho plausível a partir de evidência já coletada
 * com prova segura: nenhum passo aqui é executado pelo app. Nada de
 * exploração, download de conteúdo sensível ou teste de credencial.
 */
public class AttackChain {

    public final String title;
    public final Finding.Severity severity;
    public final List<String> steps;   // caminho narrado, passo a passo
    public final String breakFirst;    // correção que quebra a cadeia primeiro
    public final String confidence;    // confiança da correlação

    private AttackChain(String title, Finding.Severity severity,
                        List<String> steps, String breakFirst, String confidence) {
        this.title = title;
        this.severity = severity;
        this.steps = steps;
        this.breakFirst = breakFirst;
        this.confidence = confidence;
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

    /**
     * Explorabilidade prática de um achado (0–100): o quão direto é o
     * caminho dele até dano real, sem depender de sorte ou de outro elo.
     * Usado para priorizar o plano de ação além da severidade bruta.
     */
    public static int exploitability(Finding f) {
        String t = f.title.toLowerCase(Locale.ROOT);
        if (t.startsWith("arquivo sensível exposto")) return 100;
        if (t.startsWith("versão com cve conhecido")) return 90;
        if (t.startsWith("painel administrativo acessível")) return 85;
        if (t.contains("http puro")) return 70;
        if (t.startsWith("listagem de diretório")) return 65;
        if (t.startsWith("certificado tls vencido")) return 60;
        if (t.startsWith("cookie com flags fracas")) return 55;
        if (t.startsWith("protocolo tls antigo")) return 45;
        if (t.startsWith("headers de segurança")) return 40;
        if (t.startsWith("painel existe")) return 35;
        if (t.startsWith("certificado tls perto")) return 30;
        if (t.startsWith("servidor anuncia")) return 20;
        if (t.startsWith("site https não respondeu")) return 15;
        return f.severity == Finding.Severity.INFO ? 0 : 25;
    }

    /** Monta as cadeias plausíveis a partir dos achados de uma execução. */
    public static List<AttackChain> analyze(List<Finding> findings) {
        List<AttackChain> chains = new ArrayList<>();
        Finding exposed = first(findings, "arquivo sensível exposto");
        Finding cve = first(findings, "versão com cve conhecido");
        Finding panelOpen = first(findings, "painel administrativo acessível");
        Finding panelProtected = first(findings, "painel existe");
        Finding http = first(findings, "site acessível sem criptografia");
        Finding headers = first(findings, "headers de segurança");
        Finding cookie = first(findings, "cookie com flags fracas");
        Finding certExpired = first(findings, "certificado tls vencido");
        Finding tlsOld = first(findings, "protocolo tls antigo");
        Finding listing = first(findings, "listagem de diretório");
        Finding wordpress = first(findings, "wordpress detectado");
        Finding version = first(findings, "servidor anuncia");

        // 1) Arquivo sensível aberto: entrada direta, com ou sem painel.
        if (exposed != null) {
            List<String> steps = new ArrayList<>();
            steps.add("Visitante anônimo pede o arquivo sensível e o servidor entrega (provado só pelo status; o conteúdo não foi baixado).");
            steps.add("Num ataque real, o conteúdo traria senhas de banco, chaves de API ou código — sem precisar de exploit nem de senha.");
            if (panelOpen != null || panelProtected != null)
                steps.add("Com essas credenciais, o próximo passo seria o painel administrativo também encontrado nesta execução.");
            else
                steps.add("Com essas credenciais, o próximo passo seria o banco de dados ou os serviços ligados às chaves vazadas.");
            chains.add(new AttackChain("Do arquivo exposto ao controle do site",
                    Finding.Severity.CRITICO, steps,
                    "Bloquear o acesso web ao arquivo e rotacionar todos os segredos que já estiveram nele — fechar só o arquivo não desfaz o vazamento.",
                    "Alta: a exposição foi confirmada por status; só o conteúdo (não baixado) é inferido."));
        }

        // 2) CVE conhecido + alvo alcançável/anunciado.
        if (cve != null) {
            List<String> steps = new ArrayList<>();
            steps.add("O fingerprint público anuncia a versão com CVE conhecido — o atacante nem precisa sondar.");
            steps.add("Ele procura o exploit público desse CVE e mira o serviço exposto.");
            if (panelOpen != null)
                steps.add("O painel administrativo acessível nesta execução dá uma segunda porta caso o exploit falhe.");
            else if (wordpress != null)
                steps.add("O WordPress detectado amplia a superfície: núcleo/temas/plugins na mesma linha de versão antiga.");
            chains.add(new AttackChain("Da versão anunciada ao exploit conhecido",
                    Finding.Severity.ALTO, steps,
                    "Atualizar o componente para a versão corrigida indicada no achado do CVE e esconder o anúncio de versão.",
                    "Média: correlação por banner — confirme a versão e os patches (backport) no servidor."));
        }

        // 3) HTTP puro + sessão/headers fracos: interceptação.
        if (http != null && (cookie != null || headers != null)) {
            List<String> steps = new ArrayList<>();
            steps.add("O site entrega conteúdo em HTTP puro, sem redirecionar para HTTPS.");
            if (cookie != null)
                steps.add("O cookie com flags fracas pode trafegar/ser lido nesse canal sem criptografia.");
            if (headers != null)
                steps.add("Sem HSTS/headers, o navegador aceita o rebaixamento para HTTP já na primeira visita.");
            steps.add("Quem estiver no caminho (Wi-Fi público, rede comprometida) lê e altera o tráfego e pode sequestrar a sessão.");
            chains.add(new AttackChain("Interceptação de sessão pelo HTTP puro",
                    Finding.Severity.ALTO, steps,
                    "Redirecionar todo o HTTP para HTTPS (301) e ativar HSTS; depois corrigir as flags do cookie.",
                    "Alta: HTTP 200 sem redirecionamento foi confirmado nesta execução."));
        }

        // 4) WordPress + wp-admin visível: automação permanente.
        if (wordpress != null && (panelOpen != null || panelProtected != null)) {
            boolean open = panelOpen != null;
            List<String> steps = new ArrayList<>();
            steps.add("Os sinais públicos de WordPress colocam o site nas listas dos robôs de ataque automatizado.");
            steps.add(open
                    ? "O painel responde aberto nesta sondagem — alvo direto de força bruta e de falhas de plugin."
                    : "O painel existe e exigiu autenticação nesta sondagem — continua sendo alvo permanente de força bruta.");
            steps.add("Uma senha fraca ou um plugin desatualizado vira controle total do site (posts, usuários, arquivos).");
            chains.add(new AttackChain("Automação contra o painel do WordPress",
                    open ? Finding.Severity.ALTO : Finding.Severity.MEDIO, steps,
                    "2FA no painel, limite de tentativas de login, atualizações automáticas e, se possível, restrição do painel por IP/VPN.",
                    "Alta quanto à exposição; o sucesso dependeria de senha/plugin — nenhum dos dois foi testado."));
        }

        // 5) Certificado vencido + HTTP puro: site falso convincente.
        if (certExpired != null && http != null) {
            List<String> steps = new ArrayList<>();
            steps.add("O certificado vencido treina o visitante a ignorar o alerta de segurança do navegador.");
            steps.add("Com HTTP puro também aberto, um site falso na mesma rede passa sem estranheza.");
            steps.add("Credenciais digitadas na página falsa vão direto para o atacante.");
            chains.add(new AttackChain("Site falso sem alerta que segure o visitante",
                    Finding.Severity.ALTO, steps,
                    "Renovar o certificado com renovação automática e redirecionar HTTP para HTTPS.",
                    "Alta: certificado vencido e HTTP aberto foram confirmados nesta execução."));
        }

        // 6) Listagem de diretório como mapa para os outros elos.
        if (listing != null && (exposed != null || panelOpen != null || version != null)) {
            List<String> steps = new ArrayList<>();
            steps.add("A listagem de diretório mostra a estrutura de arquivos do servidor para qualquer visitante.");
            steps.add("Backups, configurações e pastas administrativas aparecem no mapa sem sondagem nenhuma.");
            steps.add("O atacante escolhe o alvo mais fraco já sabendo onde ele está.");
            chains.add(new AttackChain("Mapa de arquivos aberto para reconhecimento",
                    Finding.Severity.MEDIO, steps,
                    "Desativar a listagem automática de diretórios e tirar backups/configurações da pasta pública.",
                    "Alta: a listagem foi vista na página inicial pública."));
        }

        // 7) TLS antigo como elo de rebaixamento.
        if (tlsOld != null && (http != null || cookie != null)) {
            List<String> steps = new ArrayList<>();
            steps.add("O servidor ainda aceita TLS antigo no handshake.");
            steps.add("Combinado com o canal fraco encontrado nesta execução, facilita forçar uma conexão mais fácil de interceptar.");
            chains.add(new AttackChain("Rebaixamento de conexão pelo TLS antigo",
                    Finding.Severity.MEDIO, steps,
                    "Desativar TLS 1.0/1.1, deixando só TLS 1.2 e 1.3.",
                    "Média: handshake antigo confirmado; a interceptação em si não foi tentada."));
        }

        // Sem combinação: a porta isolada mais explorável vira a cadeia.
        if (chains.isEmpty()) {
            Finding worst = null;
            for (Finding f : findings) {
                if (f.severity == Finding.Severity.INFO) continue;
                if (worst == null || exploitability(f) > exploitability(worst)) worst = f;
            }
            if (worst != null) {
                List<String> steps = new ArrayList<>();
                steps.add(worst.attackPath != null ? worst.attackPath : worst.detail);
                steps.add("Nenhum outro achado desta execução se combina com essa porta — corrigi-la fecha o caminho conhecido.");
                chains.add(new AttackChain("Porta mais explorável: " + worst.title,
                        worst.severity, steps, worst.fix,
                        "Baseada num achado isolado confirmado nesta execução."));
            }
        }
        return chains;
    }

    private static Finding first(List<Finding> findings, String titlePrefixLower) {
        for (Finding f : findings)
            if (f.title.toLowerCase(Locale.ROOT).startsWith(titlePrefixLower)) return f;
        return null;
    }
}
