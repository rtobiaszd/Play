package com.rtzd.dnsentinela;

import java.util.List;
import java.util.Locale;

/**
 * "IA local" do MVP: motor heurístico offline que roda 100% no aparelho.
 *
 * Honestidade: isto ainda NÃO é um modelo de linguagem (LLM) embutido.
 * É um conjunto de regras de especialista que interpreta os dados
 * coletados, classifica severidade, explica impacto e recomenda correção
 * em pt-BR. A interface {@link AiAnalyzer} permite trocar este motor por
 * um LLM local (ex.: Gemma/MediaPipe) ou API externa depois.
 */
public class LocalAiAnalyzer implements AiAnalyzer {

    @Override public String engineName() {
        return "IA local heurística offline (MVP, sem LLM embutido)";
    }

    // ---------------------------------------------------------------- DNS
    @Override
    public void analyzeDns(DnsAuditor.DnsData d, ScanResult r) {
        List<String> a = d.get("A"), aaaa = d.get("AAAA"), ns = d.get("NS"),
                mx = d.get("MX"), txt = d.get("TXT"), caa = d.get("CAA");

        r.facts.add("Domínio: " + d.domain);
        r.facts.add("A: " + joinOr(a, "nenhum"));
        r.facts.add("AAAA (IPv6): " + joinOr(aaaa, "nenhum"));
        r.facts.add("NS: " + joinOr(ns, "nenhum"));
        r.facts.add("MX: " + joinOr(mx, "nenhum"));
        r.facts.add("CAA: " + joinOr(caa, "nenhum"));
        r.facts.add("DNSSEC validado (flag AD): " + (d.dnssecValidated ? "sim" : "não"));
        for (String t : txt) r.facts.add("TXT: " + t);
        if (d.dmarc != null) r.facts.add("DMARC: " + d.dmarc);
        for (java.util.Map.Entry<String,String> e : d.dkim.entrySet())
            r.facts.add("DKIM (" + e.getKey() + "): publicado");
        if (d.mtaSts != null) r.facts.add("MTA-STS: " + d.mtaSts);
        if (d.tlsRpt != null) r.facts.add("TLS-RPT: " + d.tlsRpt);
        for (String t : d.tlsaWeb) r.facts.add("TLSA web (_443._tcp): " + t);
        for (java.util.Map.Entry<String,List<String>> e : d.tlsaMail.entrySet())
            for (String t : e.getValue()) r.facts.add("TLSA e-mail (_25._tcp." + e.getKey() + "): " + t);
        if (d.bimi != null) r.facts.add("BIMI: " + d.bimi);
        for (java.util.Map.Entry<String,String> e : d.cnames.entrySet())
            r.facts.add("CNAME " + e.getKey() + " → " + e.getValue());
        if (d.openResolver != null) {
            r.facts.add("Resolvedor testado: " + d.openResolverTarget
                    + " → " + (d.openResolver ? "ABERTO (responde recursão)" : "fechado"));
        }
        for (String e : d.errors) r.facts.add("⚠️ " + e);

        if (a.isEmpty() && aaaa.isEmpty()) {
            add(r, Finding.Severity.ALTO, "Domínio sem registro A/AAAA",
                    "Nenhum endereço IP publicado para " + d.domain + ".",
                    "O site/serviço não resolve; pode ser domínio parado, erro de configuração ou registro removido.",
                    "Publique um registro A (e AAAA se tiver IPv6) apontando para o servidor correto, ou confirme que o domínio é só para e-mail.", 15);
        }
        if (aaaa.isEmpty() && !a.isEmpty()) {
            add(r, Finding.Severity.INFO, "Sem IPv6 (AAAA)",
                    "Só há registro A (IPv4).",
                    "Não é falha de segurança, mas limita alcance em redes IPv6.",
                    "Se o provedor suportar, publique AAAA.", 0);
        }

        // NS
        if (ns.isEmpty()) {
            add(r, Finding.Severity.ALTO, "Sem registros NS visíveis",
                    "A consulta NS não retornou servidores autoritativos.",
                    "Sem NS o domínio fica refém da delegação no registrador e pode parar de resolver.",
                    "Confira a delegação no registrador e publique pelo menos 2 NS.", 15);
        } else if (ns.size() == 1) {
            add(r, Finding.Severity.MEDIO, "Apenas 1 servidor NS",
                    "NS único: " + ns.get(0),
                    "Ponto único de falha: se esse servidor cair, o domínio inteiro some (site e e-mail).",
                    "Use pelo menos 2 NS em redes diferentes (o provedor de DNS geralmente já oferece).", 10);
        } else {
            NsPolicy.Result nsPolicy = NsPolicy.evaluate(ns);
            if (nsPolicy.weak()) {
                add(r, Finding.Severity.BAIXO, "NS sem diversidade (mesmo provedor)",
                        "Política declarada, mas com: "
                                + joinOr(nsPolicy.weaknesses, "") + ".",
                        "Queda, erro ou comprometimento desse único provedor derruba a delegação inteira: site e e-mail param de resolver juntos, sem rota alternativa.",
                        "Adicione um NS secundário de outro provedor/rede (DNS secundário) ou confirme que o provedor opera os NS em redes realmente independentes.",
                        4);
            }
        }

        // DNSSEC
        if (!d.dnssecValidated) {
            add(r, Finding.Severity.MEDIO, "DNSSEC não validado",
                    "A resposta não veio com a flag AD (Authenticated Data).",
                    "Sem DNSSEC, respostas DNS podem ser forjadas (cache poisoning), redirecionando visitantes e e-mails.",
                    "Ative DNSSEC no provedor de DNS e publique o registro DS no registrador.", 10);
        } else {
            add(r, Finding.Severity.INFO, "DNSSEC validado",
                    "Flag AD presente na resposta.",
                    "As respostas DNS são autenticadas, reduzindo risco de forja.",
                    "Mantenha as chaves/DS atualizados ao trocar de provedor.", 0);
        }

        // CAA
        if (caa.isEmpty()) {
            add(r, Finding.Severity.BAIXO, "Sem registro CAA",
                    "Nenhum CAA publicado.",
                    "Qualquer autoridade certificadora pode emitir certificado TLS para o domínio, aumentando risco de certificado indevido.",
                    "Publique CAA restringindo às CAs que você usa, ex.: 0 issue \"letsencrypt.org\".", 5);
        } else {
            CaaPolicy.Result caaPolicy = CaaPolicy.evaluate(caa);
            if (caaPolicy.weak()) {
                add(r, caaPolicy.severe ? Finding.Severity.MEDIO : Finding.Severity.BAIXO,
                        "CAA não restringe emissão de certificado",
                        "CAA publicado, mas com: " + joinOr(caaPolicy.weaknesses, "") + ".",
                        "Parece protegido, mas certificado indevido continua possível (ou a renovação pode travar sem aviso), abrindo caminho p/ site falso com TLS válido.",
                        "Deixe no CAA só a(s) CA(s) que você usa (0 issue \"letsencrypt.org\"), acrescente 0 iodef \"mailto:voce@seudominio\" p/ receber recusas e remova tags críticas desconhecidas.",
                        caaPolicy.severe ? 8 : 4);
            } else if (caaPolicy.blocksAll) {
                r.facts.add("CAA: emissão de certificado bloqueada (issue \";\")");
            } else {
                r.facts.add("CAA: emissão restrita à(s) CA(s) declarada(s), com iodef");
            }
        }

        // SPF / DMARC / MX
        String spf = null;
        java.util.List<String> spfRecords = new java.util.ArrayList<>();
        for (String t : txt) {
            String clean = t.replace("\"", "").trim();
            if (clean.toLowerCase(Locale.ROOT).startsWith("v=spf1")) {
                spf = clean;
                spfRecords.add(clean);
            }
        }
        boolean sendsMail = !mx.isEmpty();
        if (spf == null) {
            add(r, sendsMail ? Finding.Severity.ALTO : Finding.Severity.MEDIO,
                    "Sem registro SPF",
                    "Nenhum TXT v=spf1 encontrado.",
                    "Qualquer servidor pode tentar enviar e-mail fingindo ser do seu domínio (spoofing/phishing).",
                    sendsMail
                        ? "Publique SPF listando só os servidores que enviam por você, terminando em -all."
                        : "Se o domínio não envia e-mail, publique \"v=spf1 -all\" para bloquear falsificação.", sendsMail ? 15 : 8);
        } else {
            String low = spf.toLowerCase(Locale.ROOT);
            if (low.contains("+all")) {
                add(r, Finding.Severity.CRITICO, "SPF permissivo demais (+all)",
                        spf,
                        "+all autoriza QUALQUER servidor do mundo a enviar como seu domínio. SPF vira enfeite.",
                        "Troque +all por -all (ou ~all durante transição) e liste só remetentes legítimos.", 25);
            } else if (low.contains("?all")) {
                add(r, Finding.Severity.ALTO, "SPF neutro (?all)",
                        spf,
                        "?all não reprova ninguém; falsificadores passam.",
                        "Use -all após confirmar todos os remetentes legítimos.", 12);
            } else if (low.contains("~all")) {
                add(r, Finding.Severity.BAIXO, "SPF em modo suave (~all)",
                        spf,
                        "~all só marca como suspeito; parte dos provedores entrega mesmo assim.",
                        "Quando estiver seguro dos remetentes, migre para -all.", 4);
            } else {
                add(r, Finding.Severity.INFO, "SPF presente e restritivo", spf,
                        "Remetentes não autorizados tendem a ser reprovados.",
                        "Revise o SPF ao trocar de provedor de e-mail.", 0);
            }
            // SPF quebrado: 2+ registros ou >10 consultas DNS viram
            // permerror e o provedor trata como se não houvesse SPF.
            SpfPolicy.Result spfPolicy = SpfPolicy.evaluate(spfRecords);
            if (spfPolicy.weak()) {
                add(r, spfPolicy.severe ? Finding.Severity.MEDIO
                                : Finding.Severity.BAIXO,
                        "SPF presente mas quebrado (permerror)",
                        spf + " — " + String.join("; ", spfPolicy.weaknesses),
                        "Com permerror o SPF deixa de proteger: e-mail falsificado pode passar e o legítimo pode ser recusado/spam.",
                        "Deixe um único registro SPF, reduza include/a/mx (achate includes do provedor p/ ip4/ip6 quando ele publicar as faixas) até ficar bem abaixo de 10 consultas e remova ptr.",
                        spfPolicy.severe ? 8 : 4);
            }
            if (!sendsMail) {
                add(r, Finding.Severity.BAIXO, "SPF sem MX",
                        "Há SPF mas nenhum MX publicado.",
                        "Incoerência: domínio declara quem envia, mas não recebe e-mail. Pode ser intencional (só envio) ou erro.",
                        "Se deveria receber e-mail, publique MX. Se é só envio, tudo bem — documente.", 4);
            }
        }

        if (d.dmarc == null) {
            add(r, sendsMail ? Finding.Severity.ALTO : Finding.Severity.MEDIO,
                    "Sem DMARC",
                    "Nenhum TXT válido em _dmarc." + d.domain + ".",
                    "Sem DMARC, você não recebe relatórios de falsificação nem define o que fazer com e-mail falso (quarentena/rejeitar).",
                    "Crie _dmarc TXT: v=DMARC1; p=none; rua=mailto:dmarc@" + d.domain
                            + " e depois evolua para p=quarantine e p=reject.", sendsMail ? 15 : 8);
        } else {
            String low = d.dmarc.toLowerCase(Locale.ROOT);
            if (low.contains("p=none")) {
                add(r, Finding.Severity.MEDIO, "DMARC só monitorando (p=none)",
                        d.dmarc,
                        "p=none só gera relatório; e-mail falso continua sendo entregue.",
                        "Após revisar os relatórios, avance para p=quarantine e depois p=reject.", 8);
            } else if (low.contains("p=quarantine")) {
                add(r, Finding.Severity.BAIXO, "DMARC em quarentena (p=quarantine)",
                        d.dmarc,
                        "E-mail falso vai para spam, mas ainda chega.",
                        "Com relatórios limpos, avance para p=reject.", 3);
            } else if (low.contains("p=reject")) {
                add(r, Finding.Severity.INFO, "DMARC forte (p=reject)", d.dmarc,
                        "E-mail que falha SPF/DKIM alinhado é rejeitado.",
                        "Mantenha rua monitorado para não quebrar remetentes legítimos novos.", 0);
            }
            if (!low.contains("rua=")) {
                add(r, Finding.Severity.BAIXO, "DMARC sem rua (relatórios)",
                        d.dmarc,
                        "Sem rua você não enxerga quem tenta falsificar seu domínio.",
                        "Adicione rua=mailto:dmarc@" + d.domain + " ao DMARC.", 3);
            }
            // p=reject parcial: pct<100 entrega o resto; sp mais fraco
            // deixa o subdomínio (o endereço do golpe) sem política.
            DmarcPolicy.Result dmarcPolicy = DmarcPolicy.evaluate(d.dmarc);
            if (dmarcPolicy.weak()) {
                add(r, dmarcPolicy.severe ? Finding.Severity.MEDIO
                                : Finding.Severity.BAIXO,
                        "DMARC forte só em parte (pct/sp)",
                        d.dmarc + " — " + String.join("; ", dmarcPolicy.weaknesses),
                        "Quem falsifica mira a parte descoberta: a fração fora do pct ou o subdomínio com sp fraco, e o e-mail falso é entregue com seu nome.",
                        "Suba pct até 100 (remova a tag) e iguale sp ao p (ex.: v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@"
                                + d.domain + ").",
                        dmarcPolicy.severe ? 8 : 4);
            }
        }

        // DKIM / MTA-STS / TLS-RPT (vetor e-mail)
        if (d.dkim.isEmpty()) {
            if (sendsMail) add(r, Finding.Severity.MEDIO, "DKIM não encontrado nos seletores comuns",
                    "Nenhum TXT v=DKIM1 em default/google/selector1/selector2/k1/mail/dkim/s1/s2._domainkey." + d.domain + ".",
                    "Sem DKIM alinhado, o DMARC depende só do SPF e e-mail legítimo pode cair em spam; falsificação fica mais fácil. Atenção: seu provedor pode usar um seletor com outro nome — confira no painel dele antes de concluir.",
                    "Ative DKIM no provedor de e-mail e publique o TXT do seletor indicado por ele; depois avance o DMARC para p=reject.", 8);
        } else {
            for (java.util.Map.Entry<String,String> e : d.dkim.entrySet()) {
                String v = e.getValue(); String low = v.toLowerCase(Locale.ROOT);
                int pi = low.indexOf("p=");
                String key = pi >= 0 ? v.substring(pi + 2).split(";")[0].trim() : "";
                if (key.isEmpty()) {
                    add(r, Finding.Severity.ALTO, "DKIM revogado/vazio (seletor " + e.getKey() + ")",
                            "TXT DKIM com p= vazio em " + e.getKey() + "._domainkey." + d.domain + ".",
                            "Chave revogada: e-mails assinados com esse seletor falham na verificação.",
                            "Se o seletor não é mais usado, remova-o; se é, republica a chave pública correta do provedor.", 10);
                } else if (key.length() < 200) {
                    add(r, Finding.Severity.MEDIO, "DKIM com chave curta (seletor " + e.getKey() + ")",
                            "Chave pública curta (" + key.length() + " caracteres base64), provável RSA 1024 ou menor.",
                            "Chave DKIM curta pode ser fatorada, permitindo assinar e-mail falso como seu domínio.",
                            "Gere chave RSA 2048 no provedor e rotacione o seletor.", 8);
                }
                // DKIM enfraquecido: t=y (teste), h=sha1, k= inválido.
                DkimPolicy.Result dkimPolicy = DkimPolicy.evaluate(v);
                if (dkimPolicy.weak()) {
                    add(r, dkimPolicy.severe ? Finding.Severity.MEDIO
                                    : Finding.Severity.BAIXO,
                            "DKIM publicado mas enfraquecido (seletor " + e.getKey() + ")",
                            String.join("; ", dkimPolicy.weaknesses),
                            "A chave existe, mas a configuração faz verificadores ignorarem ou não punirem a assinatura: falsificação fica mais fácil e o DMARC perde força.",
                            "Remova t=y, use h=sha256 (ou sem tag h), k=rsa/ed25519 e v=DKIM1 como primeira tag; depois reteste até o achado sumir.",
                            dkimPolicy.severe ? 8 : 4);
                }
                if (!key.isEmpty() && key.length() >= 200) {
                    add(r, Finding.Severity.INFO, "DKIM publicado (seletor " + e.getKey() + ")",
                            "Chave pública presente (" + key.length() + " caracteres base64).",
                            "E-mail assinado pode ser verificado e alinhado ao DMARC.",
                            "Rotacione a chave periodicamente e ao trocar de provedor.", 0);
                }
            }
        }
        if (sendsMail && d.mtaSts == null) {
            add(r, Finding.Severity.BAIXO, "Sem MTA-STS",
                    "Nenhum TXT v=STSv1 em _mta-sts." + d.domain + ".",
                    "Sem MTA-STS, um atacante pode forçar rebaixamento para SMTP sem TLS e interceptar e-mail em trânsito.",
                    "Publique _mta-sts TXT (v=STSv1; id=...) e a política em https://mta-sts." + d.domain + "/.well-known/mta-sts.txt com mode: enforce.", 4);
        } else if (d.mtaSts != null) {
            add(r, Finding.Severity.INFO, "MTA-STS publicado", d.mtaSts,
                    "Remetentes são instruídos a exigir TLS ao entregar para seus MX.",
                    "Mantenha a política HTTPS coerente com os MX atuais.", 0);
        }
        if (sendsMail && d.tlsRpt == null) {
            add(r, Finding.Severity.BAIXO, "Sem TLS-RPT",
                    "Nenhum TXT v=TLSRPTv1 em _smtp._tls." + d.domain + ".",
                    "Sem TLS-RPT você não recebe relatórios de falhas de TLS na entrega de e-mail.",
                    "Publique _smtp._tls TXT: v=TLSRPTv1; rua=mailto:tlsrpt@" + d.domain, 3);
        }

        WildcardDns.Result wildcard = WildcardDns.evaluate(d.wildcardAnswers);
        if (wildcard.present) {
            add(r, Finding.Severity.BAIXO, "DNS curinga (*." + d.domain + ") ativo",
                    "Subdomínio inexistente " + d.wildcardProbe + " resolveu para "
                            + String.join(", ", wildcard.answers)
                            + (wildcard.alias ? " (curinga via CNAME)." : "."),
                    "Qualquer nome sob o domínio existe: facilita phishing com subdomínio "
                            + "oficial (login." + d.domain + ") e mascara subdomínio pendurado. "
                            + "Pode ser intencional (SaaS multi-tenant) — confirme se é o caso.",
                    "Se não for intencional, remova o registro * e publique só os subdomínios "
                            + "reais; reteste: subdomínio aleatório deve voltar NXDOMAIN.", 4);
        }

        // CNAME pendurado / takeover (v0.40.0)
        for (java.util.Map.Entry<String,String> e : d.cnames.entrySet()) {
            DanglingCname.Result cn = DanglingCname.evaluate(
                    e.getValue(), d.cnameTargetResolves.get(e.getKey()));
            if (cn.severe) add(r, Finding.Severity.ALTO,
                    "CNAME pendurado p/ serviço reivindicável (takeover): " + e.getKey(),
                    e.getKey() + " → " + cn.target + " (" + cn.service
                            + "), mas o alvo não resolve mais (recurso apagado).",
                    "Quem reivindicar esse nome no " + cn.service + " passa a responder "
                            + "pelo seu subdomínio oficial: página falsa e cookies com domínio legítimo.",
                    "Remova o CNAME de " + e.getKey() + " agora ou recrie o recurso no "
                            + cn.service + " sob sua conta; reteste: o alvo deve resolver "
                            + "p/ o seu serviço ou o CNAME deve sumir.", 15);
            else if (cn.dangling) add(r, Finding.Severity.MEDIO,
                    "CNAME pendurado (alvo não resolve): " + e.getKey(),
                    e.getKey() + " → " + cn.target + ", que não resolve (NXDOMAIN/sem A/AAAA).",
                    "Subdomínio quebrado e, se o alvo for de serviço reivindicável, "
                            + "outra pessoa pode tomá-lo e responder pelo nome oficial.",
                    "Remova o CNAME de " + e.getKey() + " ou aponte p/ um alvo seu que "
                            + "resolva; reteste: alvo resolvendo ou CNAME removido.", 8);
        }

        // DANE/TLSA + BIMI (v0.14.0)
        java.util.List<String> allTlsa = new java.util.ArrayList<>(d.tlsaWeb);
        for (List<String> v : d.tlsaMail.values()) allTlsa.addAll(v);
        if (!allTlsa.isEmpty()) {
            boolean malformed = false, fullCert = false;
            for (String t : allTlsa) {
                int[] p = DnsTrust.parseTlsa(t);
                if (p == null) malformed = true;
                else if (p[2] == 0) fullCert = true;
            }
            if (malformed) add(r, Finding.Severity.MEDIO, "Registro TLSA malformado",
                    "TLSA fora do formato RFC 6698 (uso/seletor/matching/hex): " + allTlsa.get(0),
                    "Quem valida DANE pode recusar a conexão (e-mail devolvido/site inacessível p/ validadores).",
                    "Corrija p/ ex. '3 1 1 <SHA-256 da chave pública>' e confira com um validador DANE antes de publicar.", 8);
            else if (!d.dnssecValidated) add(r, Finding.Severity.MEDIO, "DANE/TLSA sem DNSSEC validado",
                    allTlsa.size() + " registro(s) TLSA publicado(s), mas a zona não validou DNSSEC (sem flag AD).",
                    "Sem DNSSEC o TLSA pode ser forjado junto com o resto do DNS: o DANE vira enfeite e não amarra o certificado de verdade.",
                    "Ative DNSSEC (DS no registrador) — é pré-requisito do DANE; depois rode de novo p/ confirmar.", 8);
            else add(r, Finding.Severity.INFO, "DANE/TLSA publicado com DNSSEC",
                    allTlsa.size() + " registro(s) TLSA (" + DnsTrust.tlsaUsageLabel(DnsTrust.parseTlsa(allTlsa.get(0))[0]) + ").",
                    "Validadores DANE só aceitam o certificado amarrado no DNS: troca de certificado por atacante é detectada.",
                    "Atualize o TLSA ANTES de trocar o certificado/chave, senão o serviço quebra p/ validadores.", 0);
            if (fullCert && !malformed) add(r, Finding.Severity.BAIXO, "TLSA com matching type 0 (certificado inteiro)",
                    "Matching type 0 publica o certificado completo no DNS.",
                    "Qualquer renovação de certificado exige republicar o TLSA junto, senão DANE quebra; registro fica enorme.",
                    "Prefira '3 1 1' (SHA-256 da chave pública/SPKI): sobrevive à renovação com a mesma chave.", 3);
        } else if (sendsMail) {
            add(r, Finding.Severity.INFO, "Sem DANE/TLSA nos MX",
                    "Nenhum TLSA em _25._tcp dos servidores MX (nem _443._tcp do site).",
                    "Não é falha: MTA-STS já cobre parte do risco. DANE é a camada extra que amarra o certificado do MX ao DNS (exige DNSSEC).",
                    "Se o provedor suportar DANE e sua zona tiver DNSSEC, publique TLSA nos MX; senão, mantenha MTA-STS enforce.", 0);
        }
        if (d.bimi != null) {
            String logo = DnsTrust.bimiTag(d.bimi, "l");
            String vmc = DnsTrust.bimiTag(d.bimi, "a");
            if (logo == null) add(r, Finding.Severity.MEDIO, "BIMI sem logotipo (l= vazio/ausente)",
                    d.bimi,
                    "Sem l= apontando p/ o SVG, nenhum provedor exibe o logotipo: registro inútil.",
                    "Publique l=https://.../logo.svg (SVG Tiny PS, quadrado) ou remova o BIMI.", 6);
            else if (!DnsTrust.dmarcStrongForBimi(d.dmarc)) add(r, Finding.Severity.MEDIO, "BIMI publicado mas DMARC fraco p/ exibir",
                    "BIMI presente, DMARC " + (d.dmarc == null ? "ausente" : "sem p=quarantine/reject") + ".",
                    "Provedores só exibem o logotipo BIMI com DMARC em quarentena/reject: hoje ele não aparece p/ ninguém.",
                    "Avance o DMARC p/ p=quarantine e depois p=reject (com relatórios rua limpos) p/ destravar o BIMI.", 6);
            else if (vmc == null) add(r, Finding.Severity.BAIXO, "BIMI sem certificado VMC/CMC (a= ausente)",
                    d.bimi,
                    "DMARC forte destrava o BIMI, mas Gmail e outros exigem VMC/CMC (a=) p/ exibir o logotipo.",
                    "Se o logotipo na caixa de entrada importa, emita VMC/CMC e publique a=https://.../vmc.pem.", 3);
            else add(r, Finding.Severity.INFO, "BIMI completo (logo + VMC, DMARC forte)", d.bimi,
                    "Logotipo verificado elegível p/ exibição nos provedores que suportam BIMI.",
                    "Renove o VMC antes de vencer e mantenha o SVG acessível em HTTPS.", 0);
        } else if (sendsMail && DnsTrust.dmarcStrongForBimi(d.dmarc)) {
            add(r, Finding.Severity.INFO, "DMARC forte: BIMI já pode ser publicado",
                    "DMARC em quarentena/reject e nenhum default._bimi encontrado.",
                    "O pré-requisito difícil (DMARC forte) já está feito: BIMI mostraria seu logotipo verificado na caixa de entrada, contra imitação visual.",
                    "Opcional: publique default._bimi TXT 'v=BIMI1; l=https://.../logo.svg; a=https://.../vmc.pem'.", 0);
        }

        // TXT expostos sensíveis
        for (String t : txt) {
            String low = t.toLowerCase(Locale.ROOT);
            if (low.contains("password") || low.contains("senha") || low.contains("secret")
                    || low.contains("api_key") || low.contains("apikey") || low.contains("token=")) {
                add(r, Finding.Severity.CRITICO, "Possível segredo em registro TXT público",
                        t,
                        "TXT é público para o mundo inteiro. Segredo ali é segredo vazado.",
                        "Remova o registro agora e rotacione a credencial exposta.", 30);
            }
        }

        // Resolvedor aberto
        if (d.openResolver != null && d.openResolver) {
            add(r, Finding.Severity.ALTO, "Resolvedor DNS aberto",
                    d.openResolverTarget + " respondeu recursão para este aparelho.",
                    "Resolvedor aberto pode ser abusado em ataques de amplificação DNS contra terceiros e gerar abuso/bloqueio do seu IP.",
                    "Restrinja recursão aos seus clientes/rede (allow-recursion/ACL) ou desative recursão se for autoritativo.", 20);
        } else if (d.openResolver != null) {
            add(r, Finding.Severity.INFO, "Resolvedor não aberto",
                    d.openResolverTarget + " não respondeu recursão para cliente externo.",
                    "Comportamento esperado para servidor autoritativo ou recursivo restrito.",
                    "Nenhuma ação.", 0);
        }
    }

    // ------------------------------------------------------------- Rede
    @Override
    public void analyzeNetwork(List<NetworkScanner.HostInfo> hosts, ScanResult r) {
        r.facts.add("Dispositivos respondendo: " + hosts.size());
        for (NetworkScanner.HostInfo h : hosts) {
            StringBuilder sb = new StringBuilder(h.ip);
            if (h.hostname != null) sb.append(" (").append(h.hostname).append(")");
            if (h.isGateway) sb.append(" [roteador/gateway]");
            if (h.isSelf) sb.append(" [este aparelho]");
            if (h.openPorts.isEmpty()) {
                sb.append(" — sem portas comuns abertas");
            } else {
                sb.append(" — portas: ");
                for (int i = 0; i < h.openPorts.size(); i++) {
                    if (i > 0) sb.append(", ");
                    int p = h.openPorts.get(i);
                    sb.append(p).append("/").append(NetworkScanner.portName(p));
                }
            }
            r.facts.add(sb.toString());
        }

        for (NetworkScanner.HostInfo h : hosts) {
            String who = h.ip + (h.hostname != null ? " (" + h.hostname + ")" : "");
            for (int p : h.openPorts) {
                switch (p) {
                    case 23:
                        add(r, Finding.Severity.CRITICO, "Telnet aberto em " + who,
                                "Porta 23/Telnet respondendo.",
                                "Telnet transmite login e senha em texto puro; qualquer um na rede pode capturar.",
                                "Desative Telnet e use SSH. Se for equipamento antigo, isole numa VLAN sem acesso.", 20);
                        break;
                    case 21:
                        add(r, Finding.Severity.ALTO, "FTP aberto em " + who,
                                "Porta 21/FTP respondendo.",
                                "FTP clássico também expõe credenciais e arquivos sem criptografia.",
                                "Migre para SFTP/FTPS ou desative se não usa.", 12);
                        break;
                    case 445:
                        add(r, Finding.Severity.ALTO, "SMB aberto em " + who,
                                "Porta 445/SMB (compartilhamento Windows) respondendo.",
                                "SMB é alvo clássico de ransomware e vazamento de arquivos se houver compartilhamento fraco.",
                                "Mantenha o sistema atualizado, desative SMBv1, exija senha forte e nunca exponha 445 para a internet.", 12);
                        break;
                    case 3389:
                        add(r, Finding.Severity.ALTO, "RDP aberto em " + who,
                                "Porta 3389/Área de Trabalho Remota respondendo.",
                                "RDP exposto sofre tentativa constante de senha; dentro da rede, um aparelho invadido vira ponte.",
                                "Exija NLA + senha forte/MFA, restrinja por firewall e nunca exponha RDP direto na internet (use VPN).", 12);
                        break;
                    case 1883:
                        add(r, Finding.Severity.MEDIO, "MQTT sem TLS em " + who,
                                "Porta 1883/MQTT respondendo.",
                                "MQTT na 1883 costuma ir sem criptografia e às vezes sem autenticação: dá para ler/comandar dispositivos IoT.",
                                "Use MQTTS (8883) com usuário/senha e ACL por tópico.", 8);
                        break;
                    case 554:
                        add(r, Finding.Severity.MEDIO, "RTSP de câmera em " + who,
                                "Porta 554/RTSP respondendo.",
                                "Câmeras com RTSP e senha padrão/fraca vazam imagem e viram entrada na rede.",
                                "Troque a senha padrão, atualize o firmware e bloqueie acesso da câmera à internet.", 8);
                        break;
                    case 80:
                    case 8080:
                        if (!h.openPorts.contains(443) && !h.openPorts.contains(8443)) {
                            add(r, Finding.Severity.MEDIO, "HTTP sem HTTPS em " + who,
                                    "Porta " + p + "/HTTP aberta sem HTTPS correspondente.",
                                    "Painel web sem criptografia expõe login e sessão para quem estiver na rede.",
                                    "Ative HTTPS no equipamento ou restrinja o painel por IP/VPN.", 6);
                        }
                        break;
                    case 9100:
                        add(r, Finding.Severity.BAIXO, "Impressora exposta em " + who,
                                "Porta 9100 (impressão RAW) respondendo.",
                                "Qualquer um na rede pode imprimir e, em modelos antigos, explorar o serviço.",
                                "Restrinja por firewall/VLAN e atualize o firmware.", 4);
                        break;
                    default:
                        break;
                }
            }
        }

        if (hosts.size() <= 1) {
            add(r, Finding.Severity.INFO, "Poucos dispositivos encontrados",
                    "Só " + hosts.size() + " aparelho(s) responderam.",
                    "Aparelhos em modo econômico ou com firewall podem não responder; ausência aqui não prova ausência na rede.",
                    "Confira também a lista de clientes DHCP no roteador.", 0);
        }
    }

    // ------------------------------------------------------------- util
    private void add(ScanResult r, Finding.Severity sev, String title, String detail,
                     String impact, String fix, int points) {
        r.findings.add(new Finding(sev, title, detail, impact, fix, points));
    }

    private String joinOr(List<String> list, String empty) {
        if (list == null || list.isEmpty()) return empty;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(list.get(i));
        }
        return sb.toString();
    }
}
