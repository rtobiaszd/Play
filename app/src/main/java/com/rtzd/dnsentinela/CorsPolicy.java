package com.rtzd.dnsentinela;

import java.util.Locale;

/**
 * Leitura da política CORS a partir dos headers de resposta (v0.19.0).
 *
 * O agente manda UMA requisição GET na página inicial com um Origin
 * externo de teste (domínio .example, que não existe) e lê só os
 * headers Access-Control-Allow-Origin / -Allow-Credentials da
 * resposta. Nenhuma credencial é enviada e nenhum corpo é lido:
 * a prova é o servidor declarar que confia numa origem qualquer.
 *
 * Regras:
 * - Origin refletido + credenciais liberadas: qualquer site pode ler
 *   respostas autenticadas da vítima no navegador dela (ALTO).
 * - Origin refletido sem credenciais: qualquer site lê respostas
 *   públicas/tokenizadas (MÉDIO).
 * - "*" com credenciais: configuração contraditória (o navegador
 *   bloqueia a leitura credenciada, mas revela intenção permissiva).
 * - "*" sozinho ou header ausente: conteúdo público ou CORS fechado,
 *   sem achado — só fato registrado.
 */
public final class CorsPolicy {

    public enum Verdict {
        REFLETIDO_COM_CREDENCIAIS,
        REFLETIDO_SEM_CREDENCIAIS,
        CURINGA_COM_CREDENCIAIS,
        CURINGA_PUBLICO,
        FECHADO
    }

    private CorsPolicy() { }

    public static Verdict evaluate(String sentOrigin, String allowOrigin,
                                   String allowCredentials) {
        if (allowOrigin == null || allowOrigin.trim().isEmpty()) return Verdict.FECHADO;
        String acao = allowOrigin.trim();
        boolean credentials = allowCredentials != null
                && allowCredentials.trim().toLowerCase(Locale.ROOT).equals("true");
        if (acao.equals("*")) {
            return credentials ? Verdict.CURINGA_COM_CREDENCIAIS : Verdict.CURINGA_PUBLICO;
        }
        if (sentOrigin != null && acao.equalsIgnoreCase(sentOrigin.trim())) {
            return credentials ? Verdict.REFLETIDO_COM_CREDENCIAIS
                    : Verdict.REFLETIDO_SEM_CREDENCIAIS;
        }
        // Liberou outra origem específica (não a de teste): lista fechada.
        return Verdict.FECHADO;
    }
}
